package httpapi

// The method, path, operation and exact accepted JSON fields form one registration.
var usersRoutes = []route{
	{"GET", "users", "users.list", ""}, {"POST", "users", "users.create", "username password display_name email role locale theme timezone"},
	{"GET", "users/{id}", "users.get", ""}, {"PATCH", "users/{id}", "users.patch", "display_name email role disabled locale theme timezone"}, {"DELETE", "users/{id}", "users.delete", ""},
	{"POST", "users/{id}/unlock", "users.unlock", ""}, {"POST", "users/{id}/reset-password", "users.reset", "password"}, {"POST", "users/{id}/totp-reset", "users.factor", ""},
}
