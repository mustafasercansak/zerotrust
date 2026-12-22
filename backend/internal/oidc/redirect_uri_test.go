package oidc

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidRedirectURI(t *testing.T) {
	for uri, want := range map[string]bool{
		"https://app.example.com/cb":      true,
		"http://localhost:3000/cb":        true,
		"http://127.0.0.1:8123/cb":        true,
		"http://[::1]:8123/cb":            true,
		"com.example.app:/callback":       true,
		"http://app.example.com/cb":       false,
		"http://localhost.evil.com/cb":    false,
		"javascript:alert(1)":             false,
		"data:text/html,x":                false,
		"https://app.example.com/cb#part": false,
		"https://user@app.example.com/cb": false,
		"https:///cb":                     false,
		"/callback":                       false,
		"":                                false,
	} {
		if got := validRedirectURI(uri); got != want {
			t.Errorf("%q: %v want %v", uri, got, want)
		}
	}
}

func TestClientHandlers_RefuseUnsafeRedirectURIs(t *testing.T) {
	h := &Handler{clientRepo: &stubClientRepo{}}
	for name, call := range map[string]struct {
		handler http.HandlerFunc
		body    string
	}{
		"create": {h.CreateClient, `{"client_id":"c","name":"n","redirect_uris":["https://ok.example.com/cb","javascript:alert(1)"]}`},
		"update": {h.UpdateClient, `{"name":"n","redirect_uris":["http://app.example.com/cb"]}`},
	} {
		rr := httptest.NewRecorder()
		call.handler(rr, setChiParam(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(call.body)), "id", "c1"))
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_redirect_uri") {
			t.Errorf("%s: status=%d body=%s", name, rr.Code, rr.Body.String())
		}
	}
}

// A client registered before the rule existed can be renamed without first
// losing its address; new unsafe addresses are still refused.
func TestUpdateClient_KeepsAStoredUnsafeRedirectURI(t *testing.T) {
	h := &Handler{clientRepo: &stubClientRepo{redirectURIs: []string{"http://old.example.com/cb"}}}
	for body, want := range map[string]int{
		`{"name":"n","redirect_uris":["http://old.example.com/cb"]}`:                               http.StatusOK,
		`{"name":"n","redirect_uris":["http://old.example.com/cb","https://new.example.com/cb"]}`:  http.StatusOK,
		`{"name":"n","redirect_uris":["http://old.example.com/cb","http://other.example.com/cb"]}`: http.StatusBadRequest,
		`{"name":"n","redirect_uris":[]}`:                                                          http.StatusBadRequest,
	} {
		rr := httptest.NewRecorder()
		h.UpdateClient(rr, setChiParam(httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body)), "id", "c1"))
		if rr.Code != want {
			t.Errorf("%s: status=%d want %d: %s", body, rr.Code, want, rr.Body.String())
		}
	}
}
