package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"servox/internal/auth"
	"strings"
	"testing"
	"testing/iotest"
)

func TestS3_5AuditFiltersAndIdentityBodyValidation(t *testing.T) {
	rt := route{op: "audit.list", fields: "name role"}
	qs := url.Values{"limit": {"1"}, "offset": {"7"}, "action": {"token.create"}, "actor": {"owner"}, "server": {"13"}, "result": {"ok"}, "from": {"2030-01-02T03:04:05+03:00"}, "to": {"2030-01-05T00:00:00Z"}}
	r := httptest.NewRequest("GET", "/api/v1/audit?"+qs.Encode(), nil)
	in, e := identityInput(r, rt, "42")
	if e != nil || in.ID != "42" || in.Page.Limit != 1 || in.Page.Offset != 7 || in.Filter.Server != 13 || in.Filter.From != "2030-01-02T00:04:05.000000000Z" {
		t.Fatal("valid filter decoding failed")
	}
	for _, q := range []string{"result=none", "action=" + strings.Repeat("x", 129), "actor=" + strings.Repeat("x", 129), "server=not-a-number", "from=tomorrow", "to=yesterday", "from=2030-02-02T00:00:00Z&to=2030-01-01T00:00:00Z", "limit=0", "limit=201", "offset=-1", "offset=unknown"} {
		r = httptest.NewRequest("GET", "/api/v1/audit?"+q, nil)
		if _, e = identityInput(r, rt, ""); e == nil || auth.MapError(e).Status != 400 {
			t.Fatalf("invalid query accepted: %s", q)
		}
	}
	for _, body := range []string{"42", "[", "not JSON", "{", "{,", "{\"name\":", "{\"name\":1,\"name\":2}", "{\"name role\":1}", "{\"other\":1}", "{\"\":1}", "{\"name\":1", "{} {}"} {
		if _, e := objectInput(strings.NewReader(body), "name role"); e == nil || auth.MapError(e).Status != 400 {
			t.Fatal("invalid body accepted")
		}
	}
	if m, e := objectInput(nil, ""); e != nil || len(m) != 0 {
		t.Fatal(e)
	}
	if m, e := objectInput(strings.NewReader("{\"name\":\"sample\",\"role\":\"viewer\"}"), "name role"); e != nil || len(m) != 2 {
		t.Fatal(e)
	}
	for _, err := range []error{errors.New("local injected read failure"), &http.MaxBytesError{Limit: 2}} {
		_, e := objectInput(iotest.ErrReader(err), "")
		f := auth.MapError(e)
		if _, lim := err.(*http.MaxBytesError); (f.Status == 413) != lim {
			t.Fatal(f.Status)
		}
	}
}
