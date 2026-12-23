package httpapi

// The method, path, operation and exact accepted JSON fields form one registration.
var meRoutes = []route{
	{"PATCH", "me", "profile", "display_name locale theme timezone"}, {"PUT", "me/password", "password", "password new_password"},
	{"POST", "me/totp/setup", "enroll", ""}, {"POST", "me/totp/enable", "enable", "code"}, {"POST", "me/totp/disable", "disable", ""}, {"POST", "me/recovery-codes", "recovery", ""},
	{"GET", "me/sessions", "sessions", ""}, {"DELETE", "me/sessions/{id}", "end-session", ""},
}
