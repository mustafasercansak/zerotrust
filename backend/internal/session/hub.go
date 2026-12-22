package session

import "sync"

// Event names a session by its login, which a refresh does not change. The refresh
// token does change: a stream may have been opened with an older or a newer one
// than the request that caused the event.
type Event struct {
	Kind    string
	LoginID string
}

// EventHub fans out session-change signals to connected clients for each user.
type EventHub struct {
	mu      sync.Mutex
	clients map[string]map[chan Event]struct{}
}

func NewEventHub() *EventHub {
	return &EventHub{clients: make(map[string]map[chan Event]struct{})}
}

func (h *EventHub) Subscribe(userID string) (chan Event, func()) {
	ch := make(chan Event, 1)
	h.mu.Lock()
	if h.clients[userID] == nil {
		h.clients[userID] = make(map[chan Event]struct{})
	}
	h.clients[userID][ch] = struct{}{}
	h.mu.Unlock()

	return ch, func() {
		h.mu.Lock()
		delete(h.clients[userID], ch)
		if len(h.clients[userID]) == 0 {
			delete(h.clients, userID)
		}
		h.mu.Unlock()
		close(ch)
	}
}

func (h *EventHub) Broadcast(userID string) {
	h.BroadcastEvent(userID, Event{Kind: "change"})
}

func (h *EventHub) BroadcastRevoked(userID, loginID string) {
	h.BroadcastEvent(userID, Event{Kind: "revoked", LoginID: loginID})
}

// BroadcastRevokedAll signals every connected client for userID that their
// session was terminated (token-reuse response, admin force-logout, etc.).
func (h *EventHub) BroadcastRevokedAll(userID string) {
	h.BroadcastEvent(userID, Event{Kind: "revoked_all"})
}

// BroadcastRevokedOthers signals that all sessions EXCEPT that of keepLoginID were
// revoked. The clients of that login get a plain "change" (their session is still
// alive); every other client gets "revoked".
func (h *EventHub) BroadcastRevokedOthers(userID, keepLoginID string) {
	h.BroadcastEvent(userID, Event{Kind: "revoked_others", LoginID: keepLoginID})
}

func (h *EventHub) BroadcastEvent(userID string, event Event) {
	if h == nil || userID == "" {
		return
	}
	if event.Kind == "" {
		event.Kind = "change"
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients[userID] {
		select {
		case ch <- event:
		default:
		}
	}
}
