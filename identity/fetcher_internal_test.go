package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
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

// A kid that the JWKS lists, but only with keys the fetcher cannot use, is
// reported as unusable with the reason, not as missing, both when the JWKS is
// fetched and when it comes from the cache; a kid that also has a usable key
// resolves to it.
func TestHTTPFetcherReportsUnusableKid(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usable, err := jws.FromPublicKey(&ecKey.PublicKey, "both")
	if err != nil {
		t.Fatal(err)
	}
	encTwin := usable // listed before the usable key with the same kid
	encTwin.Use = "enc"
	encKey := encTwin
	encKey.Kid = "enc"
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Bytes, err := p384.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	p384Key := JWK{Kty: "EC", Crv: "P-384", Kid: "p384", X: b64(p384Bytes[1:49]), Y: b64(p384Bytes[49:])}
	client, _ := agentHost(t, encKey, p384Key, encTwin, usable)

	const clientID = "https://agent.example/agent.json"
	for kid, want := range map[string]string{
		"enc":     `kid "enc" is in JWKS but unusable: unsupported JWK use "enc"`,
		"p384":    `kid "p384" is in JWKS but unusable: unsupported EC curve "P-384"`,
		"missing": `kid "missing" not found in JWKS`,
	} {
		f := NewHTTPFetcher(WithHTTPClient(client))
		for _, path := range []string{"fetched", "cached"} {
			if _, _, err := f.FetchKey(t.Context(), clientID, kid); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("kid %q, %s JWKS: err = %v; want it to contain %q", kid, path, err, want)
			}
		}
	}
	f := NewHTTPFetcher(WithHTTPClient(client))
	for _, path := range []string{"fetched", "cached"} {
		if pub, _, err := f.FetchKey(t.Context(), clientID, "both"); err != nil || pub == nil {
			t.Errorf("kid with an unusable and a usable key, %s JWKS: (%v, %v); want the usable key", path, pub, err)
		}
	}
}

// FetchKey caches a JWKS before any signature is checked, so any host serving
// CIMDs can fill the JWKS cache with documents of its choosing. A cached JWKS
// whose JWKs are all unusable must cost little memory, however many JWKs it
// lists: the cache's bound is a number of documents, not of bytes.
func TestHTTPFetcherCachedUnusableJWKSIsSmall(t *testing.T) {
	// A JWKS of DefaultMaxBodyBytes made of the smallest JWKs: {"kid":"<n>"}.
	var b strings.Builder
	b.WriteString(`{"keys":[{"kid":"0"}`)
	lastKid := "0"
	for i := 1; ; i++ {
		jwk := `,{"kid":"` + strconv.Itoa(i) + `"}`
		if int64(b.Len()+len(jwk)+len(`]}`)) > DefaultMaxBodyBytes {
			break
		}
		b.WriteString(jwk)
		lastKid = strconv.Itoa(i)
	}
	b.WriteString(`]}`)
	jwksBody := b.String()

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := jwksBody
		if !strings.HasSuffix(r.URL.Path, "/jwks.json") {
			meta, err := json.Marshal(ClientMetadata{
				ClientID:                r.URL.String(),
				ClientName:              "Agent",
				JWKSURI:                 r.URL.String() + "/jwks.json",
				RedirectURIs:            []string{},
				TokenEndpointAuthMethod: "private_key_jwt",
			})
			if err != nil {
				return nil, err
			}
			body = string(meta)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	f := NewHTTPFetcher(WithHTTPClient(&http.Client{Transport: rt}))
	now := time.Unix(1790900000, 0)
	f.now = func() time.Time { return now } // nothing expires

	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}
	clientID := func(i int) string { return fmt.Sprintf("https://agent.example/a%d", i) }
	unusable := func(kid string) string { return fmt.Sprintf("kid %q is in JWKS but unusable", kid) }
	const agents = 32
	before := heap()
	for i := range agents {
		// The kid looked up is the last one listed: its reason is kept however
		// many JWKs come before it.
		if _, _, err := f.FetchKey(t.Context(), clientID(i), lastKid); err == nil || !strings.Contains(err.Error(), unusable(lastKid)) {
			t.Fatalf("FetchKey(%q, %q) error = %v; want %q", clientID(i), lastKid, err, unusable(lastKid))
		}
	}
	perAgent := (heap() - before) / agents
	runtime.KeepAlive(f)
	if len(f.jwksCache) != agents {
		t.Fatalf("JWKS cache holds %d documents; want %d", len(f.jwksCache), agents)
	}
	// From the cache, the first kids listed are still reported as unusable.
	if _, _, err := f.FetchKey(t.Context(), clientID(0), "1"); err == nil || !strings.Contains(err.Error(), unusable("1")) {
		t.Fatalf("FetchKey(%q, \"1\") from the cache: error = %v; want %q", clientID(0), err, unusable("1"))
	}
	t.Logf("each cached %d-byte JWKS of unusable JWKs (and its CIMD) retains %d bytes", len(jwksBody), perAgent)
	if perAgent > 16*1024 {
		t.Fatalf("each cached %d-byte JWKS of unusable JWKs (and its CIMD) retains %d bytes; want at most 16 KiB", len(jwksBody), perAgent)
	}
}
