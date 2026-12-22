package middleware

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// KeepStreamOpen lifts the server's read and write timeouts for one long-lived
// response. The read timeout matters too: when it fires, net/http treats the
// connection as gone and cancels the request context.
func KeepStreamOpen(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	for _, err := range []error{rc.SetWriteDeadline(time.Time{}), rc.SetReadDeadline(time.Time{})} {
		if err != nil && !errors.Is(err, http.ErrNotSupported) {
			slog.Warn("could not lift the connection timeout for an event stream", "error", err)
		}
	}
}
