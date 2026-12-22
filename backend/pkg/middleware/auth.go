package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/zerotrust/backend/internal/auth"
)

type contextKey string

const ClaimsKey contextKey = "claims"

func Authenticate(ks *auth.KeyStore, authSvc *auth.Service) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractToken(r)
			if token == "" {
				writeError(w, http.StatusUnauthorized, "missing_token")
				return
			}

			claims, err := auth.ValidateAccessToken(ks, token)
			if err != nil {
				if err == auth.ErrExpiredToken {
					writeError(w, http.StatusUnauthorized, "token_expired")
					return
				}
				writeError(w, http.StatusUnauthorized, "invalid_token")
				return
			}

			if err := authSvc.EvaluateAccess(r.Context(), claims, r.RemoteAddr, r.Header.Get("User-Agent"), ClientInfo(r)); err != nil {
				status, code := AccessDenial(err)
				writeError(w, status, code)
				return
			}

			if claims.Confirmation != nil && claims.Confirmation.JKT != "" {
				dpopHeader := r.Header.Get("DPoP")
				if dpopHeader == "" {
					writeError(w, http.StatusUnauthorized, "invalid_dpop_proof")
					return
				}
				jkt, jti, err := auth.ValidateDPoPProofForToken(dpopHeader, r.Method, r.URL.Path, token)
				if err != nil || jkt != claims.Confirmation.JKT {
					writeError(w, http.StatusUnauthorized, "invalid_dpop_proof")
					return
				}
				// Reject replayed proofs (same jti within the skew window). #35
				if err := authSvc.ConsumeDPoPProof(r.Context(), jti); err != nil {
					if errors.Is(err, auth.ErrDPoPUnavailable) {
						writeError(w, http.StatusServiceUnavailable, "dpop_unavailable")
						return
					}
					writeError(w, http.StatusUnauthorized, "invalid_dpop_proof")
					return
				}
			}

			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AccessDenial maps an EvaluateAccess error to the HTTP status and error code
// reported to the caller. 403 means the session itself is fine but a network or
// device rule forbids the request.
func AccessDenial(err error) (status int, code string) {
	switch {
	case errors.Is(err, auth.ErrDeviceNotAllowed):
		return http.StatusForbidden, "device_not_allowed"
	case errors.Is(err, auth.ErrIPNotAllowed):
		return http.StatusForbidden, "ip_not_allowed"
	case errors.Is(err, auth.ErrCountryNotAllowed):
		return http.StatusForbidden, "country_not_allowed"
	case errors.Is(err, auth.ErrInactiveUser):
		return http.StatusUnauthorized, "user_inactive"
	default:
		return http.StatusUnauthorized, "invalid_token"
	}
}

func ClaimsFrom(ctx context.Context) *auth.Claims {
	c, _ := ctx.Value(ClaimsKey).(*auth.Claims)
	return c
}

// extractToken reads the access token from the httpOnly cookie first,
// then falls back to the Authorization header for API clients: Bearer, or DPoP
// for tokens bound to a client key (RFC 9449 §7.1).
func extractToken(r *http.Request) string {
	if c, err := r.Cookie("access_token"); err == nil && c.Value != "" {
		return c.Value
	}
	h := r.Header.Get("Authorization")
	for _, scheme := range []string{"Bearer ", "DPoP "} {
		if token, ok := strings.CutPrefix(h, scheme); ok {
			return token
		}
	}
	return ""
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// ClientInfo returns the device details the frontend sends in X-Client-Info.
func ClientInfo(r *http.Request) map[string]string {
	raw := r.Header.Get("X-Client-Info")
	if raw == "" {
		return nil
	}
	var clientInfo map[string]string
	if err := json.Unmarshal([]byte(raw), &clientInfo); err != nil {
		return nil
	}
	return clientInfo
}
