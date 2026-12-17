package identity

import (
	"strconv"
	"testing"
	"time"
)

// Once the store holds more than 4096 live entries, a prune is due only when
// it has doubled since the previous one, so a burst of n inserts visits O(n)
// entries in all rather than every entry on every insert.
func TestMemoryReplayStoreSweepsAreAmortized(t *testing.T) {
	const n = 20000
	cur := time.Unix(1790900000, 0)
	m := NewMemoryReplayStore()
	// Every call moves the clock by a nanosecond, so that m.lastPrune shows which
	// calls pruned; nothing expires and the periodic prune never comes due.
	m.Now = func() time.Time {
		cur = cur.Add(time.Nanosecond)
		return cur
	}
	visited := 0
	for i := range n {
		before, last := len(m.entries), m.lastPrune
		if replayed, err := m.CheckAndRemember(t.Context(), "dpop:k", strconv.Itoa(i), 2*time.Minute); err != nil || replayed {
			t.Fatalf("insert %d = (%v, %v)", i, replayed, err)
		}
		if !m.lastPrune.Equal(last) {
			visited += before
		}
	}
	if visited > 2*n {
		t.Fatalf("prunes visited %d entries for %d inserts; want at most %d", visited, n, 2*n)
	}
	for _, i := range []int{0, n / 2, n - 1} {
		if replayed, _ := m.CheckAndRemember(t.Context(), "dpop:k", strconv.Itoa(i), 2*time.Minute); !replayed {
			t.Errorf("jti %d forgotten before it expired", i)
		}
	}
}
