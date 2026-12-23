// Package secrets handles the application's private values without logging their contents.
package secrets

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const keySize = 32

var errMissingFile = errors.New("master key file is missing")
var errInvalidKey = errors.New("invalid master key: expected 32 bytes encoded in base64")

// ProtectProcess must precede key generation or loading. The panel targets Linux.
func ProtectProcess() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }

func GenerateFile(path string) (string, error) {
	return generateFile(path, os.CreateTemp, syncKeyDirectory)
}
func syncKeyDirectory(path string) error {
	d, err := os.OpenFile(path, os.O_RDONLY|unix.O_DIRECTORY, 0) // #nosec G304 -- Sync only the configured key output's parent directory.
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
func generateFile(path string, create func(string, string) (*os.File, error), syncDir func(string) error) (string, error) {
	var key [keySize]byte
	_, _ = rand.Read(key[:])
	defer clear(key[:])
	data := make([]byte, base64.StdEncoding.EncodedLen(len(key))+1)
	defer clear(data)
	base64.StdEncoding.Encode(data, key[:])
	data[len(data)-1] = '\n'
	if err := publishKeyFile(path, data, create); err != nil {
		return "", err
	}
	// The contents were synced before linking. The containing filesystem must
	// also persist the final name before we release a fingerprint to the caller.
	if err := syncDir(filepath.Dir(path)); err != nil {
		return "", errors.New("master key file was created, but its directory could not be synced; keep the file and verify storage durability before use")
	}
	sum := sha256.Sum256(key[:])
	return hex.EncodeToString(sum[:4]), nil
}

func publishKeyFile(path string, data []byte, create func(string, string) (*os.File, error)) error {
	f, err := create(filepath.Dir(path), ".servox-key-*")
	if err != nil {
		return errors.New("cannot create private master key file")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	modeErr := f.Chmod(0600)
	_, writeErr := f.Write(data)
	if errors.Join(modeErr, writeErr, f.Sync(), f.Close()) != nil {
		return errors.New("cannot write private master key file")
	}
	// Link is atomic and never replaces an existing path, including a symlink.
	if err = os.Link(f.Name(), path); err != nil {
		return errors.New("cannot publish master key: output must be new")
	}
	return nil
}

func decodeKey(data []byte) (Secret, error) {
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) != base64.StdEncoding.EncodedLen(keySize) {
		return Secret{}, errInvalidKey
	}
	buf := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	n, err := base64.StdEncoding.Strict().Decode(buf, data)
	if err != nil || n != keySize {
		clear(buf)
		return Secret{}, errInvalidKey
	}
	return own(buf[:n]), nil
}

// ReadKeyFile reads only the file descriptor whose type and permissions were checked.
func ReadKeyFile(path string) (Secret, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) // #nosec G304 -- This is the explicitly configured credential path, checked on its open descriptor.
	if errors.Is(err, os.ErrNotExist) {
		return Secret{}, errMissingFile
	}
	if err != nil {
		return Secret{}, errors.New("cannot open master key file")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&^os.FileMode(0600) != 0 {
		return Secret{}, errors.New("master key file must be regular and have permissions no broader than 0600")
	}
	return decodeReader(f)
}
func decodeReader(src io.Reader) (Secret, error) {
	data, err := io.ReadAll(io.LimitReader(src, int64(base64.StdEncoding.EncodedLen(keySize)+3)))
	defer clear(data)
	if err != nil {
		return Secret{}, errors.New("cannot read master key file")
	}
	return decodeKey(data)
}

// Load returns whether the fallback environment source was selected. Always
// remove it from this process's inherited environment before returning.
func Load(get func(string) string) (Secret, bool, error) {
	defer func() { _ = os.Unsetenv("SERVOX_MASTER_KEY") }()
	if d := get("CREDENTIALS_DIRECTORY"); d != "" {
		key, e := ReadKeyFile(filepath.Join(d, "master_key"))
		if !errors.Is(e, errMissingFile) {
			return key, false, e
		}
	}
	if path := get("SERVOX_MASTER_KEY_FILE"); path != "" {
		key, e := ReadKeyFile(path)
		return key, false, e
	}
	val := get("SERVOX_MASTER_KEY")
	if val == "" {
		return Secret{}, false, errors.New("master key is required")
	}
	data := []byte(val)
	defer clear(data)
	key, err := decodeKey(data)
	return key, true, err
}
