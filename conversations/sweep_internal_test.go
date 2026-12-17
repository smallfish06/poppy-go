package conversations

import (
	"fmt"
	"testing"
	"time"
)

// Once the store holds more than 4096 live conversations or 16384 live
// request IDs, a prune is due only when a map has doubled since the previous
// one, so a Start does not scan both maps under the lock every other
// conversation operation needs.
func TestMemoryStoreSweepsAreAmortized(t *testing.T) {
	const (
		n         = 6000 // conversations
		followUps = 4    // user messages per conversation after the opening one
	)
	cur := time.Unix(1790900000, 0)
	m := NewMemoryStore()
	// Every call moves the clock by a nanosecond, so that m.lastPrune shows which
	// calls pruned; nothing expires and the periodic prune never comes due.
	m.Now = func() time.Time {
		cur = cur.Add(time.Nanosecond)
		return cur
	}
	owner := Owner{ClientID: "https://agent.example/agent.json", UserID: "usr"}
	text := "hello"
	msg := func() *Message { return &Message{Text: &text} }
	visited := 0
	for i := range n {
		// Requests grow five times as fast as conversations, so the request-ID map
		// passes 16384 first and the conversation map passes 4096 later.
		before, last := len(m.convs)+len(m.requests), m.lastPrune
		convID, _, created, err := m.Start(t.Context(), owner, StartRequest{ID: fmt.Sprintf("req_%d", i), Message: msg()}, "start", "{}")
		if err != nil || !created {
			t.Fatalf("Start %d = (%v, %v)", i, created, err)
		}
		if !m.lastPrune.Equal(last) {
			visited += before
		}
		for j := range followUps {
			req := MessageRequest{ID: fmt.Sprintf("req_%d_%d", i, j), Message: msg()}
			if _, _, created, err := m.AppendUserMessage(t.Context(), owner, convID, req, "message", "{}"); err != nil || !created {
				t.Fatalf("AppendUserMessage %d/%d = (%v, %v)", i, j, created, err)
			}
		}
	}
	stored := len(m.convs) + len(m.requests)
	if stored != n*(2+followUps) {
		t.Fatalf("store holds %d conversations and %d request IDs; want %d and %d", len(m.convs), len(m.requests), n, n*(1+followUps))
	}
	if visited > 2*stored {
		t.Fatalf("prunes visited %d entries for %d stored; want at most %d", visited, stored, 2*stored)
	}
}

func TestMemoryStorePeriodicPruneScalesWithRetention(t *testing.T) {
	cur := time.Unix(1790900000, 0)
	m := NewMemoryStore() // DefaultRetention = 30d -> periodic interval capped at 24h
	m.Now = func() time.Time { return cur }

	owner := Owner{ClientID: "https://agent.example/agent.json", UserID: "usr_periodic"}
	msg := &Message{Author: Author{Type: AuthorTypeAgent}, Text: new("hi")}
	if _, _, _, err := m.Start(t.Context(), owner, StartRequest{ID: "p1", Message: msg}, "POST /", `{"id":"p1"}`); err != nil {
		t.Fatal(err)
	}
	firstPrune := m.lastPrune

	// Advancing by 1 hour must not trigger a periodic scan for 30-day conversations.
	cur = cur.Add(time.Hour)
	if _, _, _, err := m.Start(t.Context(), owner, StartRequest{ID: "p2", Message: msg}, "POST /", `{"id":"p2"}`); err != nil {
		t.Fatal(err)
	}
	if !m.lastPrune.Equal(firstPrune) {
		t.Fatalf("periodic prune ran after 1h for 30d retention: lastPrune %v -> %v", firstPrune, m.lastPrune)
	}

	// Advancing past 24h triggers the periodic prune.
	cur = cur.Add(24 * time.Hour)
	if _, _, _, err := m.Start(t.Context(), owner, StartRequest{ID: "p3", Message: msg}, "POST /", `{"id":"p3"}`); err != nil {
		t.Fatal(err)
	}
	if !m.lastPrune.Equal(cur) {
		t.Fatalf("periodic prune did not run after 24h: lastPrune=%v, now=%v", m.lastPrune, cur)
	}

	// Negative retention disables periodic pruning completely.
	disabled := NewMemoryStore()
	disabled.Retention = -1
	disabled.Now = func() time.Time { return cur }
	if _, _, _, err := disabled.Start(t.Context(), owner, StartRequest{ID: "d1", Message: msg}, "POST /", `{"id":"d1"}`); err != nil {
		t.Fatal(err)
	}
	if !disabled.lastPrune.IsZero() {
		t.Fatalf("negative retention should skip periodic prune tracking, got lastPrune=%v", disabled.lastPrune)
	}
}
