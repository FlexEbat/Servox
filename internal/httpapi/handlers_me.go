package httpapi

// The method, path, operation and exact accepted JSON fields form one registration.
var meRoutes = []route{
	{"PATCH", "me", "profile", "display_name locale theme timezone", "user.profile"}, {"PUT", "me/password", "password", "password new_password", "user.password"},
	{"POST", "me/totp/setup", "enroll", "", "auth.totp_setup"}, {"POST", "me/totp/enable", "enable", "code", "auth.totp_enable"}, {"POST", "me/totp/disable", "disable", "", "auth.totp_disable"}, {"POST", "me/recovery-codes", "recovery", "", "auth.recovery"},
	{"GET", "me/sessions", "sessions", "", ""}, {"DELETE", "me/sessions/{id}", "end-session", "", "session.revoke"},
}
