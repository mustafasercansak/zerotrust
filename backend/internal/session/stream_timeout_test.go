package session

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The server closes ordinary connections after its read and write timeouts; an
// event stream has to outlive both.
func TestEvents_OutlivesTheServerTimeouts(t *testing.T) {
	hub := NewEventHub()
	h := NewHandler(&fakeStore{}, hub)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Events(w, withClaimsExpiryAndJTI(r, "u1", "jti-1", time.Now().Add(time.Hour)))
	}))
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Config.WriteTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/api/v1/sessions/events")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer resp.Body.Close()
	lines := make(chan string, 16)
	go func() {
		defer close(lines)
		for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
			lines <- sc.Text()
		}
	}()

	time.Sleep(600 * time.Millisecond)
	hub.Broadcast("u1")
	deadline := time.After(3 * time.Second)
	for {
		select {
		case line, open := <-lines:
			if !open {
				t.Fatal("the stream was cut")
			}
			if line == "data: change" {
				return
			}
		case <-deadline:
			t.Fatal("no event arrived")
		}
	}
}
