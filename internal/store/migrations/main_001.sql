-- Servox v1 main.db (project specification v2, section 4).

CREATE TABLE IF NOT EXISTS user (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT COLLATE NOCASE NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    auth_source TEXT NOT NULL CHECK (auth_source IN ('local', 'oidc')),
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL CHECK (must_change_password IN (0, 1)),
    totp_secret_enc TEXT NOT NULL,
    totp_enabled INTEGER NOT NULL CHECK (totp_enabled IN (0, 1)),
    totp_last_step INTEGER NOT NULL,
    oidc_issuer TEXT NOT NULL,
    oidc_subject TEXT NOT NULL,
    locale TEXT NOT NULL CHECK (locale IN ('ru', 'en')),
    theme TEXT NOT NULL CHECK (theme IN ('system', 'light', 'dark')),
    timezone TEXT NOT NULL DEFAULT 'UTC',
    disabled INTEGER NOT NULL CHECK (disabled IN (0, 1)),
    failed_logins INTEGER NOT NULL,
    lock_level INTEGER NOT NULL,
    locked_until TEXT NOT NULL,
    password_changed_at TEXT NOT NULL,
    last_login_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_code (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    code_hmac TEXT NOT NULL,
    used_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    step_up_until TEXT NOT NULL,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_token (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES user(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    ip_allowlist TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (user_id, name)
);

CREATE TABLE IF NOT EXISTS login_attempt (
    ip TEXT NOT NULL,
    window_start TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (ip, window_start)
);

CREATE TABLE IF NOT EXISTS server_group (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT COLLATE NOCASE NOT NULL UNIQUE,
    position INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS server (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT COLLATE NOCASE NOT NULL UNIQUE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    group_id INTEGER REFERENCES server_group(id) ON DELETE SET NULL,
    country TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('provisioning', 'online', 'offline', 'unknown', 'error', 'host_key_mismatch', 'auth_failed')),
    last_error TEXT NOT NULL,
    privilege_mode TEXT NOT NULL CHECK (privilege_mode IN ('sudo', 'root', 'none')),
    jump_server_id INTEGER REFERENCES server(id) ON DELETE RESTRICT,
    host_key_type TEXT NOT NULL,
    host_key_fingerprint TEXT NOT NULL,
    host_key_pinned_at TEXT NOT NULL,
    os_id TEXT NOT NULL,
    os_version TEXT NOT NULL,
    kernel TEXT NOT NULL,
    arch TEXT NOT NULL,
    exporter_state TEXT NOT NULL CHECK (exporter_state IN ('none', 'installing', 'running', 'down', 'failed')),
    exporter_version TEXT NOT NULL,
    terminal_enabled INTEGER NOT NULL DEFAULT 1 CHECK (terminal_enabled IN (0, 1)),
    maintenance_until TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS server_tag (
    server_id INTEGER NOT NULL REFERENCES server(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY (server_id, tag)
);

CREATE TABLE IF NOT EXISTS server_credential (
    server_id INTEGER PRIMARY KEY REFERENCES server(id) ON DELETE CASCADE,
    public_key TEXT NOT NULL,
    private_key_enc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    rotate_after TEXT NOT NULL,
    prev_public_key TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_check (
    server_id INTEGER NOT NULL REFERENCES server(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('pending_updates', 'pending_security_updates', 'reboot_required')),
    value INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    PRIMARY KEY (server_id, kind)
);

CREATE TABLE IF NOT EXISTS metric_policy (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    builtin INTEGER NOT NULL CHECK (builtin IN (0, 1)),
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'group', 'server')),
    scope_id INTEGER CHECK ((scope_type = 'global' AND scope_id IS NULL) OR (scope_type != 'global' AND scope_id IS NOT NULL)),
    match_name TEXT NOT NULL,
    match_labels TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('store', 'skip')),
    resolution TEXT NOT NULL CHECK (resolution IN ('raw', '5m')),
    retention_days INTEGER CHECK (retention_days IS NULL OR retention_days BETWEEN 1 AND 3650),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    position INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS template (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('builtin', 'custom')),
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL,
    interpreter TEXT NOT NULL CHECK (interpreter IN ('bash', 'sh')),
    body TEXT NOT NULL,
    check_body TEXT NOT NULL,
    rollback_body TEXT NOT NULL,
    params TEXT NOT NULL,
    min_role TEXT NOT NULL CHECK (min_role IN ('operator', 'admin')),
    os_family TEXT NOT NULL,
    read_only INTEGER NOT NULL CHECK (read_only IN (0, 1)),
    dangerous INTEGER NOT NULL CHECK (dangerous IN (0, 1)),
    idempotent INTEGER NOT NULL CHECK (idempotent IN (0, 1)),
    needs_privilege INTEGER NOT NULL CHECK (needs_privilege IN (0, 1)),
    safe_apply INTEGER NOT NULL CHECK (safe_apply IN (0, 1)),
    external_code INTEGER NOT NULL CHECK (external_code IN (0, 1)),
    timeout_seconds INTEGER NOT NULL DEFAULT 300,
    version INTEGER NOT NULL,
    created_by INTEGER REFERENCES user(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS variable (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global', 'group', 'server')),
    scope_id INTEGER CHECK ((scope_type = 'global' AND scope_id IS NULL) OR (scope_type != 'global' AND scope_id IS NOT NULL)),
    value_enc TEXT NOT NULL,
    is_secret INTEGER NOT NULL CHECK (is_secret IN (0, 1)),
    updated_by INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('script', 'builtin_op', 'docker_op', 'ansible')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'waiting_canary', 'succeeded', 'failed', 'partial', 'cancelled', 'expired', 'dry_run')),
    title TEXT NOT NULL,
    template_id INTEGER REFERENCES template(id) ON DELETE SET NULL,
    body_snapshot TEXT NOT NULL,
    params TEXT NOT NULL,
    targets TEXT NOT NULL,
    options TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('manual', 'api', 'schedule', 'automation', 'workflow')),
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'token', 'system')),
    actor_id INTEGER,
    actor_name TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    depth INTEGER NOT NULL,
    parent_job_id INTEGER,
    created_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_run (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES job(id) ON DELETE CASCADE,
    server_id INTEGER REFERENCES server(id) ON DELETE SET NULL,
    server_name TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'skipped', 'cancelled', 'unknown', 'expired', 'rolled_back')),
    exit_code INTEGER,
    error_code TEXT NOT NULL,
    output_truncated INTEGER NOT NULL CHECK (output_truncated IN (0, 1)),
    queued_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    UNIQUE (job_id, server_id, attempt)
);

CREATE TABLE IF NOT EXISTS job_output (
    run_id INTEGER NOT NULL REFERENCES job_run(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    stream TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr')),
    data TEXT NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS schedule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    cron TEXT NOT NULL,
    timezone TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    action TEXT NOT NULL,
    misfire_policy TEXT NOT NULL CHECK (misfire_policy IN ('skip', 'run_once')),
    concurrency TEXT NOT NULL CHECK (concurrency IN ('skip_if_running', 'allow')),
    next_run_at TEXT NOT NULL,
    last_run_at TEXT NOT NULL,
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    steps TEXT NOT NULL,
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workflow_run (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id INTEGER NOT NULL REFERENCES workflow(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'cancelled')),
    current_step INTEGER NOT NULL,
    context TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    depth INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS automation_rule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('alert_firing', 'alert_resolved', 'job_finished', 'server_online', 'server_offline', 'server_rebooted', 'host_key_changed')),
    trigger_filter TEXT NOT NULL,
    action TEXT NOT NULL,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    max_runs_per_hour INTEGER NOT NULL DEFAULT 3,
    consecutive_failures INTEGER NOT NULL,
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_seen (
    event_id TEXT NOT NULL,
    rule_id INTEGER NOT NULL,
    at TEXT NOT NULL,
    PRIMARY KEY (event_id, rule_id)
);

CREATE TABLE IF NOT EXISTS alert_rule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    kind TEXT NOT NULL CHECK (kind IN ('server_unreachable', 'exporter_down', 'host_key_changed', 'metric_threshold', 'disk_fill_prediction', 'systemd_unit_failed', 'docker_container_down', 'reboot_required', 'pending_security_updates', 'tls_cert_expiry', 'tcp_port_closed', 'job_failed', 'key_rotation_failed')),
    selector TEXT NOT NULL,
    params TEXT NOT NULL,
    for_seconds INTEGER NOT NULL DEFAULT 0,
    resolve_after_seconds INTEGER NOT NULL DEFAULT 60,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    repeat_seconds INTEGER NOT NULL DEFAULT 0,
    escalation_id INTEGER REFERENCES escalation_policy(id) ON DELETE SET NULL,
    channel_ids TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id INTEGER NOT NULL REFERENCES alert_rule(id) ON DELETE CASCADE,
    server_id INTEGER REFERENCES server(id) ON DELETE SET NULL,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('firing', 'resolved')),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    subject TEXT NOT NULL,
    value REAL NOT NULL,
    started_at TEXT NOT NULL,
    resolved_at TEXT NOT NULL,
    acked_at TEXT NOT NULL,
    last_notified_at TEXT NOT NULL,
    acked_by INTEGER REFERENCES user(id) ON DELETE SET NULL,
    suppressed INTEGER NOT NULL CHECK (suppressed IN (0, 1)),
    escalation_step INTEGER NOT NULL,
    notify_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS channel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('telegram', 'matrix', 'email', 'webhook')),
    config_enc TEXT NOT NULL,
    locale TEXT NOT NULL CHECK (locale IN ('ru', 'en')),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    quiet_hours TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS escalation_policy (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    steps TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS silence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    selector TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    comment TEXT NOT NULL,
    created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alert(id) ON DELETE CASCADE,
    channel_id INTEGER NOT NULL REFERENCES channel(id) ON DELETE CASCADE,
    event TEXT NOT NULL CHECK (event IN ('firing', 'resolved', 'repeat', 'digest', 'test')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'deferred', 'sent', 'failed')),
    attempts INTEGER NOT NULL,
    next_attempt_at TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    error_code TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS docker_state (
    server_id INTEGER NOT NULL REFERENCES server(id) ON DELETE CASCADE,
    container_id TEXT NOT NULL,
    name TEXT NOT NULL,
    image TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('created', 'running', 'paused', 'restarting', 'exited', 'dead')),
    health TEXT NOT NULL CHECK (health IN ('', 'healthy', 'unhealthy', 'starting')),
    restart_count INTEGER NOT NULL,
    oom_killed INTEGER NOT NULL CHECK (oom_killed IN (0, 1)),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (server_id, container_id)
);

CREATE TABLE IF NOT EXISTS ansible_project (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL CHECK (source IN ('inline', 'git')),
    git_url TEXT NOT NULL,
    git_ref TEXT NOT NULL,
    git_key_enc TEXT NOT NULL,
    git_host_fingerprint TEXT NOT NULL,
    vault_password_enc TEXT NOT NULL,
    synced_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ansible_file (
    project_id INTEGER NOT NULL REFERENCES ansible_project(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    content TEXT NOT NULL,
    PRIMARY KEY (project_id, path)
);

CREATE TABLE IF NOT EXISTS terminal_session (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES user(id) ON DELETE SET NULL,
    server_id INTEGER REFERENCES server(id) ON DELETE SET NULL,
    user_name TEXT NOT NULL,
    server_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL,
    bytes_in INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    recorded INTEGER NOT NULL CHECK (recorded IN (0, 1))
);

CREATE TABLE IF NOT EXISTS terminal_recording (
    session_id INTEGER NOT NULL REFERENCES terminal_session(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    at_ms INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (session_id, seq)
);

CREATE TABLE IF NOT EXISTS audit_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'token', 'system', 'automation', 'anonymous')),
    actor_id INTEGER,
    actor_name TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id INTEGER,
    server_id INTEGER,
    ip TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('ok', 'denied', 'error')),
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS setting (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL CHECK (json_valid(value))
);

CREATE UNIQUE INDEX IF NOT EXISTS user_oidc_identity ON user(oidc_issuer, oidc_subject) WHERE oidc_issuer <> '' AND oidc_subject <> '';
CREATE UNIQUE INDEX IF NOT EXISTS variable_name_scope ON variable(name, scope_type, COALESCE(scope_id, 0));
CREATE UNIQUE INDEX IF NOT EXISTS job_idempotency ON job(idempotency_key) WHERE idempotency_key <> '';
CREATE UNIQUE INDEX IF NOT EXISTS alert_firing_fingerprint ON alert(fingerprint) WHERE state = 'firing';
