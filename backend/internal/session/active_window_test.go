package session

import (
	"context"
	"testing"
)

type idleSettings map[string]int

func (s idleSettings) GetInt(_ context.Context, key string, def int) int {
	if v, ok := s[key]; ok {
		return v
	}
	return def
}

// The list and the hourly cleanup must not treat a session as gone while the
// configured idle timeout still allows it to be refreshed.
func TestActiveWindow_FollowsTheIdleTimeouts(t *testing.T) {
	for name, tc := range map[string]struct {
		settings SettingReader
		want     string
	}{
		"no settings":       {nil, "300 seconds"},
		"defaults":          {idleSettings{}, "300 seconds"},
		"long for users":    {idleSettings{"session_idle_timeout_seconds": 3600}, "3600 seconds"},
		"longer for admins": {idleSettings{"session_idle_timeout_seconds": 60, "session_idle_timeout_seconds_admin": 1800}, "1800 seconds"},
	} {
		r := &Repository{}
		r.SetSettings(tc.settings)
		if got := r.activeWindow(context.Background()); got != tc.want {
			t.Errorf("%s: window=%q want %q", name, got, tc.want)
		}
	}
}
