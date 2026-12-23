package inprocess

import (
	"golang.org/x/oauth2"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestS3_9SyntheticProviderCannotReachOtherOrigins(t *testing.T) {
	p := Provider{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })}
	c := p.Context(t.Context()).Value(oauth2.HTTPClient).(*http.Client)
	r := httptest.NewRequest("GET", Origin+"/discovery", nil)
	r.RequestURI = ""
	v, e := c.Do(r)
	if e != nil || v.StatusCode != 204 {
		t.Fatal(e)
	}
	_ = v.Body.Close()
	for _, s := range []string{"https://other.invalid", "http://identity.invalid", "https://user@identity.invalid"} {
		r = httptest.NewRequest("GET", s, nil)
		if _, e = p.RoundTrip(r); e == nil {
			t.Fatal("non-fixture endpoint accepted")
		}
	}
}
