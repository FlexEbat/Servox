package httpapi

import (
	"net/http"
	"regexp"
	"testing"
)

func TestS3_2EveryMutationDeclaresAnAuditAction(t *testing.T) {
	ok := regexp.MustCompile("^[a-z][a-z0-9_]*[.][a-z][a-z0-9_]*$")
	for _, rt := range authRoutes {
		if rt.method != http.MethodGet || rt.op == "oidc.callback" {
			if !ok.MatchString(rt.audit) {
				t.Errorf("%s %s lacks an audit action", rt.method, rt.path)
			}
		}
	}
}
