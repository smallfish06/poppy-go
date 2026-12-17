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
