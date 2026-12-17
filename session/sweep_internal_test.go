package session

import (
	"fmt"
	"testing"
	"time"
)

// Once the store holds more than 4096 live Session records or delegated-key
// bindings, a prune is due only when a map has doubled since the previous one,
// so requests do not each scan both maps.
func TestMemoryStoreSweepsAreAmortized(t *testing.T) {
	const n = 10000
	cur := time.Unix(1790900000, 0)
	m := NewMemoryStore()
	// Every call moves the clock by a nanosecond, so that m.lastPrune shows which
	// calls pruned; nothing expires and the periodic prune never comes due.
	m.Now = func() time.Time {
		cur = cur.Add(time.Nanosecond)
		return cur
	}
	visited, calls := 0, 0
	call := func(f func() error) {
		t.Helper()
		before, last := len(m.sessions)+len(m.delegatedKey), m.lastPrune
		if err := f(); err != nil {
			t.Fatal(err)
		}
		calls++
		if !m.lastPrune.Equal(last) {
			visited += before
		}
	}
	const clientID = "https://agent.example/agent.json"
	for i := range n {
		// A new Session with a new delegated key, and a second request on it.
		key := Key{ClientID: clientID, SID: fmt.Sprintf("sid_%022d", i), UserID: "usr"}
		call(func() error {
			_, err := m.BindDelegatedKey(t.Context(), clientID, fmt.Sprintf("tp_%d", i), key.UserID, cur.Add(time.Hour))
			return err
		})
		for range 2 {
			call(func() error {
				_, _, err := m.LookupOrCreate(t.Context(), key, "")
				return err
			})
		}
	}
	if visited > 2*calls {
		t.Fatalf("prunes visited %d entries for %d calls; want at most %d", visited, calls, 2*calls)
	}
	if len(m.sessions) != n || len(m.delegatedKey) != n {
		t.Fatalf("store holds %d records and %d bindings; want %d of each", len(m.sessions), len(m.delegatedKey), n)
	}
}
