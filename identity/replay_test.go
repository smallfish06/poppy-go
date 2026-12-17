package identity_test

import (
	"crypto/rand"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go/identity"
)

// Distinct (namespace, jti) pairs never share an entry, even when the strings
// they would make joined with a separator are equal.
func TestMemoryReplayStoreKeepsPairsApart(t *testing.T) {
	m := identity.NewMemoryReplayStore()
	for _, pair := range [][2]string{
		{"a\x00", "bc"},
		{"a", "\x00bc"},
		{"a\x00b", "c"},
		{"", "a\x00bc"},
	} {
		replayed, err := m.CheckAndRemember(t.Context(), pair[0], pair[1], time.Minute)
		if err != nil || replayed {
			t.Errorf("first (%q, %q) = (%v, %v); want (false, nil)", pair[0], pair[1], replayed, err)
		}
	}
	if replayed, _ := m.CheckAndRemember(t.Context(), "a", "\x00bc", time.Minute); !replayed {
		t.Error(`second ("a", "\x00bc") not reported as replayed`)
	}
}

// An entry takes the same memory whatever the client put in jti. Anyone can
// sign a DPoP proof, so with default replay protection a store keeping the jti
// itself held about 27 KiB per accepted proof for minutes.
func TestMemoryReplayStoreEntrySizeDoesNotDependOnJTI(t *testing.T) {
	const n = 2000
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	m := identity.NewMemoryReplayStore()
	before := heap()
	for range n {
		jti := strings.Repeat(rand.Text(), 1000) // 26,000 bytes
		if replayed, err := m.CheckAndRemember(t.Context(), "dpop:"+rand.Text(), jti, 2*time.Minute); err != nil || replayed {
			t.Fatalf("CheckAndRemember = (%v, %v)", replayed, err)
		}
	}
	perEntry := (heap() - before) / n
	runtime.KeepAlive(m)
	if perEntry > 1024 {
		t.Fatalf("%d entries with 26 KB jti values retain %d bytes each; want at most 1 KiB", n, perEntry)
	}
}
