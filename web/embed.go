// Package web exposes only the built SPA, not source files or local configuration.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var assets embed.FS

func Assets() (fs.FS, error) { return fs.Sub(assets, "dist") }
