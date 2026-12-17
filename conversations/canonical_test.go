package conversations_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/smallfish06/poppy-go"
	"github.com/smallfish06/poppy-go/conversations"
)

// §8.3: bodies that compare equal must be the same request. A body that repeats a member
// name, or whose request, message or author object has member names that differ only in
// case (encoding/json matches field names case-insensitively, and the last one wins), is
// ambiguous: invalid_request, so that a retry is not answered with the response to a
// body whose names decoded to another request.
func TestRequestBodyRejectsAmbiguousNames(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_ambiguous")
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("k0"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	pay := func(amount string) string {
		return `{"author":{"type":"agent"},"text":"pay ` + amount + `"}`
	}

	for _, tc := range []struct{ path, body string }{
		// Same members in another order: equal canonical forms, different requests.
		{"/poppy/conversations", `{"id":"k1","message":` + pay("10") + `,"Message":` + pay("9999") + `}`},
		{"/poppy/conversations", `{"id":"k1","Message":` + pay("9999") + `,"message":` + pay("10") + `}`},
		{"/poppy/conversations", `{"id":"k1","ID":"k2","message":` + pay("1") + `}`},
		{"/poppy/conversations", `{"id":"k1","message":` + pay("1") + ",\"me\u017f\u017fage\":" + pay("2") + `}`}, // long s folds to s
		{base + "/messages", `{"id":"k3","message":` + pay("10") + `,"MESSAGE":` + pay("9999") + `}`},
		{base + "/messages", `{"id":"k3","message":{"author":{"type":"agent"},"text":"a","Text":"b"}}`},
		{base + "/messages", `{"id":"k3","message":{"author":{"type":"agent","Type":"human"},"text":"a"}}`},
		// Repeated names, at any depth.
		{base + "/messages", `{"id":"k3","message":{"author":{"type":"agent"},"data":{"a":1}},"message":{"author":{"type":"agent"},"text":"x"}}`},
		{base + "/messages", `{"id":"k3","message":{"author":{"type":"agent"},"text":"a","text":"b"}}`},
		{base + "/messages", `{"id":"k3","message":{"author":{"type":"agent"},"data":{"x":1,"x":2}}}`},
		{base + "/messages", `{"id":"k3","message":{"author":{"type":"agent"},"data":{"x":[{"y":1,"y":1}]}}}`},
		{base + "/close", `{"id":"k4","id":"k4"}`},
	} {
		rec := serve(mux, signed(t, sess, http.MethodPost, tc.path, tc.body, ""))
		requireStatus(t, rec, http.StatusBadRequest)
		requireCode(t, rec, poppy.CodeInvalidRequest)
	}

	// Inside data, context and extensions, names that differ only in case are distinct.
	body := `{"id":"k5","message":{"author":{"type":"agent"},"data":{"X":1,"x":2},"context":{"Id":"a","id":"b"}}}`
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", body, "")), http.StatusAccepted)
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", body, "")), http.StatusAccepted)
	if got := readEvents(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", ""))); len(got.Events) != 2 || got.Closed {
		t.Fatalf("conversation has %d events (closed %v), want the opening message and k5", len(got.Events), got.Closed)
	}
}

// A number out of float64 range is invalid_request, as when bodies were decoded with
// float64 numbers: stored, it would make the conversation's events undecodable for
// readers that use float64. A number that rounds to zero is accepted, as before.
func TestRequestBodyRejectsNumbersOutOfRange(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_range")
	withData := func(id, data string) string {
		return `{"id":"` + id + `","message":{"author":{"type":"agent"},"data":` + data + `}}`
	}

	rec := serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", withData("e1", `{"x":1e400}`), ""))
	requireStatus(t, rec, http.StatusBadRequest)
	requireCode(t, rec, poppy.CodeInvalidRequest)
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("e2"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	rec = serve(mux, signed(t, sess, http.MethodPost, base+"/messages", withData("e3", `{"x":[-1e400]}`), ""))
	requireStatus(t, rec, http.StatusBadRequest)
	requireCode(t, rec, poppy.CodeInvalidRequest)
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", withData("e4", `{"x":1e-400}`), "")), http.StatusAccepted)

	rec = requireStatus(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", "")), http.StatusOK)
	var events struct{ Events []any }
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil || len(events.Events) != 2 {
		t.Fatalf("events = %d, %v; want the opening message and e4, decodable with float64 numbers", len(events.Events), err)
	}
}

// A body that is not valid UTF-8 is invalid_request: encoding/json decodes each invalid
// byte to U+FFFD, so two bodies that differ only in invalid bytes compared equal while
// data, context and extensions are kept as sent (a retry got the response to another
// request), and the conversation's events were not valid UTF-8.
func TestRequestBodyRejectsInvalidUTF8(t *testing.T) {
	ag, v := newRegressionAgent(t)
	h := &conversations.Handler{Verifier: v, Store: conversations.NewMemoryStore()}
	mux := http.NewServeMux()
	h.Register(mux, "/poppy/conversations")
	sess, _ := ag.NewSession(regressionAudience, "usr_utf8")
	withData := func(id, acct string) string {
		return `{"id":"` + id + `","message":{"author":{"type":"agent"},"data":{"acct":"` + acct + `"}}}`
	}
	refused := func(path, body string) {
		t.Helper()
		rec := serve(mux, signed(t, sess, http.MethodPost, path, body, ""))
		requireStatus(t, rec, http.StatusBadRequest)
		requireCode(t, rec, poppy.CodeInvalidRequest)
	}

	refused("/poppy/conversations", withData("u1", "1\xff"))
	refused("/poppy/conversations", withData("u1", "1\xfe")) // a retry with another invalid byte
	convID := conversationID(t, requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, "/poppy/conversations", startBody("u2"), "")), http.StatusCreated))
	base := "/poppy/conversations/" + convID
	refused(base+"/messages", withData("u3", "\xc3"))
	refused(base+"/messages", `{"id":"u4","message":{"author":{"type":"agent"},"text":"pay \xed\xa0\x80"}}`) // an encoded surrogate
	refused(base+"/close", `{"id":"u5","\xff":1}`)
	// U+FFFD itself is valid UTF-8, written or escaped.
	requireStatus(t, serve(mux, signed(t, sess, http.MethodPost, base+"/messages", withData("u6", "1\ufffd\\ufffd"), "")), http.StatusAccepted)

	rec := requireStatus(t, serve(mux, signed(t, sess, http.MethodGet, base+"/events", "", "")), http.StatusOK)
	if !utf8.Valid(rec.Body.Bytes()) {
		t.Fatalf("events are not valid UTF-8: %q", rec.Body.Bytes())
	}
	if got := readEvents(t, rec); len(got.Events) != 2 || got.Closed {
		t.Fatalf("conversation has %d events (closed %v), want the opening message and u6", len(got.Events), got.Closed)
	}
}

func TestCanonicalJSONObject(t *testing.T) {
	for _, tc := range []struct{ in, want string }{ // want "" means invalid_request
		{`{"b":1,"a":[1.0,2,1e2]}`, `{"a":[1.0,2,1e2],"b":1}`},
		{`{"n":9007199254740993,"m":-12345678901234567890}`, `{"m":-12345678901234567890,"n":9007199254740993}`},
		{" {\"a\" : \"x\"} \n\t", `{"a":"x"}`},
		{`{"a":{"z":null,"y":true}}`, `{"a":{"y":true,"z":null}}`},
		{`{"a":{},"b":[],"c":[{}]}`, `{"a":{},"b":[],"c":[{}]}`},
		// Strings and names are re-encoded as encoding/json writes them (see Store).
		{`{"b":"x<y&z>","a":"\u0041\/"}`, `{"a":"A/","b":"x\u003cy\u0026z\u003e"}`},
		{`{"c":"\b\f\u0001\u007f\u2028\u2029\n\r\t\"\\"}`, `{"c":"\b\f\u0001` + "\x7f" + `\u2028\u2029\n\r\t\"\\"}`},
		{`{"\u00e9":"\u00e9","\u0062":"\ud83d\ude00","a":1}`, `{"a":1,"b":"😀","é":"é"}`},
		// Not a single JSON object.
		{`{"a":1} {}`, ""},
		{`{"a":1}{}`, ""},
		{`{"a":1} null`, ""},
		{`{"a":1}x`, ""},
		{`{"a":1}}`, ""},
		{`{"a":1}{`, ""},
		{`{"a":1} []`, ""},
		{`{"a":1`, ""},
		{`{"a":1,}`, ""},
		{`{"a" 1}`, ""},
		{`{1:2}`, ""},
		{`{"a":[1,]}`, ""},
		{`{"a":[1}`, ""},
		{`{"a":{"b":1]}`, ""},
		{`}`, ""},
		{`[1]`, ""},
		{`"x"`, ""},
		{``, ""},
		// Nesting depth as json.Unmarshal allows it.
		{`{"a":` + strings.Repeat("[", 9999) + strings.Repeat("]", 9999) + `}`, `{"a":` + strings.Repeat("[", 9999) + strings.Repeat("]", 9999) + `}`},
		{`{"a":` + strings.Repeat("[", 10000) + strings.Repeat("]", 10000) + `}`, ""},
		// Repeated names at any depth; case variants in the request, message and author.
		{`{"a":1,"a":1}`, ""},
		{`{"a":{"b":1,"b":2}}`, ""},
		{`{"a":[{"b":1},{"c":1,"c":1}]}`, ""},
		{`{"id":"x","Id":"y"}`, ""},
		{`{"message":{"text":"a","TEXT":"b"}}`, ""},
		{`{"Message":{"author":{"type":"a","tYpe":"b"}}}`, ""},
		{"{\"message\":{\"author\":{\"\u212aind\":\"a\",\"kind\":\"b\"}}}", ""}, // Kelvin sign folds to k
		{`{"message":{"data":{"X":1,"x":2}},"other":{"A":1,"a":2}}`, `{"message":{"data":{"X":1,"x":2}},"other":{"A":1,"a":2}}`},
		// Numbers out of float64 range; numbers that round to zero are kept as written.
		{`{"a":1e400}`, ""},
		{`{"a":[-1e400]}`, ""},
		{`{"a":{"b":1.8e308}}`, ""},
		{`{"a":1e-400,"b":1.7e308,"c":-4.9e-324}`, `{"a":1e-400,"b":1.7e308,"c":-4.9e-324}`},
		// Not valid UTF-8, anywhere; U+FFFD itself is valid.
		{"{\"a\":\"1\xff\"}", ""},
		{"{\"a\":{\"b\xfe\":1}}", ""},
		{"{\"a\":\"\xed\xa0\x80\"}", ""},
		{"{\"a\":\"\xf0\x9f\"}", ""},
		{"{\"a\":\"\ufffd\"}", "{\"a\":\"\ufffd\"}"},
	} {
		got, perr := conversations.CanonicalJSONObject([]byte(tc.in))
		switch {
		case tc.want == "" && (perr == nil || perr.Code != poppy.CodeInvalidRequest):
			t.Errorf("canonical(%.60q) = %.60q, %v; want invalid_request", tc.in, got, perr)
		case tc.want != "" && (perr != nil || got != tc.want):
			t.Errorf("canonical(%.60q) = %.60q, %v; want %.60q", tc.in, got, perr, tc.want)
		}
	}
}
