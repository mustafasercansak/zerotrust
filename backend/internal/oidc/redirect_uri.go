package oidc

import (
	"net"
	"net/url"
	"strings"
)

// validRedirectURIs reports whether every address may receive an authorization
// code: https anywhere, http only on the user's own machine, and app schemes in
// reverse domain form (RFC 8252 section 7.1, e.g. com.example.app:/callback).
// The dot keeps out javascript:, data: and similar schemes.
func validRedirectURIs(uris []string) bool {
	for _, raw := range uris {
		if !validRedirectURI(raw) {
			return false
		}
	}
	return len(uris) > 0
}

func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(raw, "#") || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Hostname() != ""
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		return host == "localhost" || (ip != nil && ip.IsLoopback())
	default:
		return strings.Contains(u.Scheme, ".")
	}
}
