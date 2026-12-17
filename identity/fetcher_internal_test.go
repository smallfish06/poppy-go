package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallfish06/poppy-go/internal/jws"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// agentHost serves a valid CIMD at every https://agent.example/{name} and, for
// it, a JWKS at https://agent.example/{name}/jwks.json, as one host can for any
// number of client_ids. It counts the requests it serves.
func agentHost(t *testing.T, keys ...JWK) (*http.Client, *atomic.Int64) {
	t.Helper()
	jwksBody, err := json.Marshal(JWKS{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	var served atomic.Int64
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		served.Add(1)
		body := jwksBody
		if !strings.HasSuffix(r.URL.Path, "/jwks.json") {
			var err error
			body, err = json.Marshal(ClientMetadata{
				ClientID:                r.URL.String(),
				ClientName:              "Agent",
				JWKSURI:                 r.URL.String() + "/jwks.json",
				RedirectURIs:            []string{},
				TokenEndpointAuthMethod: "private_key_jwt",
			})
			if err != nil {
				return nil, err
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})
	return &http.Client{Transport: rt}, &served
}

// The CIMD and JWKS caches are keyed by URLs the Personal Agent chooses, so
// each holds at most maxCacheEntries documents, even when none has expired.
func TestHTTPFetcherCachesAreBounded(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jws.FromPublicKey(&key.PublicKey, "k1")
	if err != nil {
		t.Fatal(err)
	}
	client, served := agentHost(t, jwk)
	f := NewHTTPFetcher(WithHTTPClient(client))
	now := time.Unix(1790900000, 0)
	f.now = func() time.Time { return now } // nothing expires

	const agents = maxCacheEntries + 500
	clientID := func(i int) string { return fmt.Sprintf("https://agent.example/a%d", i) }
	for i := range agents {
		if _, _, err := f.FetchKey(t.Context(), clientID(i), "k1"); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.metaCache) > maxCacheEntries || len(f.jwksCache) > maxCacheEntries {
		t.Fatalf("caches hold %d CIMDs and %d JWKS; want at most %d each", len(f.metaCache), len(f.jwksCache), maxCacheEntries)
	}
	// The latest documents are cached: no further fetch.
	before := served.Load()
	if _, _, err := f.FetchKey(t.Context(), clientID(agents-1), "k1"); err != nil {
		t.Fatal(err)
	}
	if got := served.Load() - before; got != 0 {
		t.Fatalf("FetchKey for the latest agent fetched %d documents; want them cached", got)
	}
}
