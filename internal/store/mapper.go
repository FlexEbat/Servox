package store

import (
	"database/sql/driver"
	"fmt"
	"slices"
	"time"
)

type DBBool bool

func (b *DBBool) Scan(raw any) error {
	v, ok := raw.(int64)
	if !ok || (v != 0 && v != 1) {
		return fmt.Errorf("invalid stored boolean (%T)", raw)
	}
	*b = DBBool(v == 1)
	return nil
}
func (b DBBool) Value() (driver.Value, error) {
	if b {
		return int64(1), nil
	}
	return int64(0), nil
}

type UTC struct{ time.Time }

func (u *UTC) Scan(raw any) error {
	s, ok := wireText(raw)
	if !ok {
		return fmt.Errorf("invalid stored time (%T)", raw)
	}
	v, e := time.Parse(time.RFC3339Nano, s)
	if e != nil {
		return fmt.Errorf("invalid stored time: %w", e)
	}
	u.Time = v.UTC()
	return nil
}
func (u UTC) Value() (driver.Value, error) {
	if u.Year() < 0 || u.Year() > 9999 {
		return nil, fmt.Errorf("time is outside ISO 8601 range")
	}
	return u.UTC().Format(time.RFC3339Nano), nil
}
func wireText(raw any) (string, bool) {
	switch v := raw.(type) {
	case string:
		return v, true
	case []byte:
		return string(v), true
	default:
		return "", false
	}
}
func scanEnum[T ~string](dst *T, raw any, allowed []T) error {
	s, ok := wireText(raw)
	if !ok || !slices.Contains(allowed, T(s)) {
		return fmt.Errorf("unknown %T value %q", *dst, s)
	}
	*dst = T(s)
	return nil
}
func enumValue[T ~string](v T, allowed []T) (driver.Value, error) {
	if !slices.Contains(allowed, v) {
		return nil, fmt.Errorf("unknown %T value %q", v, v)
	}
	return string(v), nil
}

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

var roleValues = []Role{RoleAdmin, RoleOperator, RoleViewer}

func (v *Role) Scan(raw any) error          { return scanEnum(v, raw, roleValues) }
func (v Role) Value() (driver.Value, error) { return enumValue(v, roleValues) }

type Locale string

const (
	LocaleRu Locale = "ru"
	LocaleEn Locale = "en"
)

var localeValues = []Locale{LocaleRu, LocaleEn}

func (v *Locale) Scan(raw any) error          { return scanEnum(v, raw, localeValues) }
func (v Locale) Value() (driver.Value, error) { return enumValue(v, localeValues) }

type Theme string

const (
	ThemeSystem Theme = "system"
	ThemeLight  Theme = "light"
	ThemeDark   Theme = "dark"
)

var themeValues = []Theme{ThemeSystem, ThemeLight, ThemeDark}

func (v *Theme) Scan(raw any) error          { return scanEnum(v, raw, themeValues) }
func (v Theme) Value() (driver.Value, error) { return enumValue(v, themeValues) }

type ServerStatus string

const (
	ServerStatusProvisioning    ServerStatus = "provisioning"
	ServerStatusOnline          ServerStatus = "online"
	ServerStatusOffline         ServerStatus = "offline"
	ServerStatusUnknown         ServerStatus = "unknown"
	ServerStatusError           ServerStatus = "error"
	ServerStatusHostKeyMismatch ServerStatus = "host_key_mismatch"
	ServerStatusAuthFailed      ServerStatus = "auth_failed"
)

var serverStatusValues = []ServerStatus{ServerStatusProvisioning, ServerStatusOnline, ServerStatusOffline, ServerStatusUnknown, ServerStatusError, ServerStatusHostKeyMismatch, ServerStatusAuthFailed}

func (v *ServerStatus) Scan(raw any) error          { return scanEnum(v, raw, serverStatusValues) }
func (v ServerStatus) Value() (driver.Value, error) { return enumValue(v, serverStatusValues) }

type PrivilegeMode string

const (
	PrivilegeModeSudo PrivilegeMode = "sudo"
	PrivilegeModeRoot PrivilegeMode = "root"
	PrivilegeModeNone PrivilegeMode = "none"
)

var privilegeModeValues = []PrivilegeMode{PrivilegeModeSudo, PrivilegeModeRoot, PrivilegeModeNone}

func (v *PrivilegeMode) Scan(raw any) error          { return scanEnum(v, raw, privilegeModeValues) }
func (v PrivilegeMode) Value() (driver.Value, error) { return enumValue(v, privilegeModeValues) }

type JobKind string

const (
	JobKindScript    JobKind = "script"
	JobKindBuiltinOp JobKind = "builtin_op"
	JobKindDockerOp  JobKind = "docker_op"
	JobKindAnsible   JobKind = "ansible"
)

var jobKindValues = []JobKind{JobKindScript, JobKindBuiltinOp, JobKindDockerOp, JobKindAnsible}

func (v *JobKind) Scan(raw any) error          { return scanEnum(v, raw, jobKindValues) }
func (v JobKind) Value() (driver.Value, error) { return enumValue(v, jobKindValues) }

type JobStatus string

const (
	JobStatusPending       JobStatus = "pending"
	JobStatusRunning       JobStatus = "running"
	JobStatusWaitingCanary JobStatus = "waiting_canary"
	JobStatusSucceeded     JobStatus = "succeeded"
	JobStatusFailed        JobStatus = "failed"
	JobStatusPartial       JobStatus = "partial"
	JobStatusCancelled     JobStatus = "cancelled"
	JobStatusExpired       JobStatus = "expired"
	JobStatusDryRun        JobStatus = "dry_run"
)

var jobStatusValues = []JobStatus{JobStatusPending, JobStatusRunning, JobStatusWaitingCanary, JobStatusSucceeded, JobStatusFailed, JobStatusPartial, JobStatusCancelled, JobStatusExpired, JobStatusDryRun}

func (v *JobStatus) Scan(raw any) error          { return scanEnum(v, raw, jobStatusValues) }
func (v JobStatus) Value() (driver.Value, error) { return enumValue(v, jobStatusValues) }

type RunStatus string

const (
	RunStatusQueued     RunStatus = "queued"
	RunStatusRunning    RunStatus = "running"
	RunStatusSucceeded  RunStatus = "succeeded"
	RunStatusFailed     RunStatus = "failed"
	RunStatusSkipped    RunStatus = "skipped"
	RunStatusCancelled  RunStatus = "cancelled"
	RunStatusUnknown    RunStatus = "unknown"
	RunStatusExpired    RunStatus = "expired"
	RunStatusRolledBack RunStatus = "rolled_back"
)

var runStatusValues = []RunStatus{RunStatusQueued, RunStatusRunning, RunStatusSucceeded, RunStatusFailed, RunStatusSkipped, RunStatusCancelled, RunStatusUnknown, RunStatusExpired, RunStatusRolledBack}

func (v *RunStatus) Scan(raw any) error          { return scanEnum(v, raw, runStatusValues) }
func (v RunStatus) Value() (driver.Value, error) { return enumValue(v, runStatusValues) }

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

var severityValues = []Severity{SeverityInfo, SeverityWarning, SeverityCritical}

func (v *Severity) Scan(raw any) error          { return scanEnum(v, raw, severityValues) }
func (v Severity) Value() (driver.Value, error) { return enumValue(v, severityValues) }

type AlertState string

const (
	AlertStateFiring   AlertState = "firing"
	AlertStateResolved AlertState = "resolved"
)

var alertStateValues = []AlertState{AlertStateFiring, AlertStateResolved}

func (v *AlertState) Scan(raw any) error          { return scanEnum(v, raw, alertStateValues) }
func (v AlertState) Value() (driver.Value, error) { return enumValue(v, alertStateValues) }

type ChannelKind string

const (
	ChannelKindTelegram ChannelKind = "telegram"
	ChannelKindMatrix   ChannelKind = "matrix"
	ChannelKindEmail    ChannelKind = "email"
	ChannelKindWebhook  ChannelKind = "webhook"
)

var channelKindValues = []ChannelKind{ChannelKindTelegram, ChannelKindMatrix, ChannelKindEmail, ChannelKindWebhook}

func (v *ChannelKind) Scan(raw any) error          { return scanEnum(v, raw, channelKindValues) }
func (v ChannelKind) Value() (driver.Value, error) { return enumValue(v, channelKindValues) }
