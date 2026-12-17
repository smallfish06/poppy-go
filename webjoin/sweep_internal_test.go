package webjoin

import (
	"strconv"
	"testing"
	"time"
)

// Step 1 is unauthenticated and issues a code per page load. Once the store
// holds more than 4096 live codes, a prune is due only when it has doubled
// since the previous one, so page loads do not each scan every code.
func TestMemoryStoreSweepsAreAmortized(t *testing.T) {
	const n = 20000
	cur := time.Unix(1790900000, 0)
	m := NewMemoryStore()
	// Every call moves the clock by a nanosecond, so that m.lastPrune shows which
	// calls pruned; nothing expires and the periodic prune never comes due.
	m.Now = func() time.Time {
		cur = cur.Add(time.Nanosecond)
		return cur
	}
	visited := 0
	for i := range n {
		before, last := len(m.entries), m.lastPrune
		if err := m.Issue(t.Context(), "code_"+strconv.Itoa(i), [32]byte{}, cur.Add(DefaultCodeTTL)); err != nil {
			t.Fatal(err)
		}
		if !m.lastPrune.Equal(last) {
			visited += before
		}
	}
	if visited > 2*n {
		t.Fatalf("prunes visited %d codes for %d Issue calls; want at most %d", visited, n, 2*n)
	}
	if len(m.entries) != n {
		t.Fatalf("store holds %d codes; want %d", len(m.entries), n)
	}
}
