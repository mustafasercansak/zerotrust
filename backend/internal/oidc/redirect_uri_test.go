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
