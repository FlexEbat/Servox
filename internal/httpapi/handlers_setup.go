package httpapi

// The method, path, operation and exact accepted JSON fields form one registration.
var setupRoutes = []route{
	{"GET", "setup/status", "status", "", ""}, {"POST", "setup", "setup", "token username password", "user.setup"},
}
