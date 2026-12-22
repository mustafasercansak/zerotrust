package middleware

import (
	"context"
	"crypto/subtle"
	"net/http"
)

type csrfFailureKey struct{}

func CSRFFailureFrom(ctx context.Context) string {
	reason, _ := ctx.Value(csrfFailureKey{}).(string)
	return reason
}

// CSRF enforces the double-submit cookie pattern for browser sessions.
// Requests with no session cookies at all are exempt: /auth/login before cookies
// exist, and API / service-account clients that send Authorization: Bearer.
func CSRF() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Safe methods never mutate state.
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}

			// Without session cookies this is a pre-auth request (e.g. login) or an
			// API client with a Bearer token. A Bearer header next to a session
			// cookie changes nothing: authentication reads the cookie first.
			_, errAT := r.Cookie("access_token")
			_, errRT := r.Cookie("refresh_token")
			if errAT != nil && errRT != nil {
				next.ServeHTTP(w, r)
				return
			}

			// Browser session exists — enforce double-submit check.
			c, err := r.Cookie("csrf_token")
			if err != nil || c.Value == "" {
				*r = *r.WithContext(context.WithValue(r.Context(), csrfFailureKey{}, "csrf_missing"))
				writeError(w, http.StatusForbidden, "csrf_missing")
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(c.Value)) != 1 {
				*r = *r.WithContext(context.WithValue(r.Context(), csrfFailureKey{}, "csrf_invalid"))
				writeError(w, http.StatusForbidden, "csrf_invalid")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
