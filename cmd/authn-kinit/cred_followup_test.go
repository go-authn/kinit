// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
)

// nonMinimal re-spells the length of one DER element with a superfluous
// octet: a leading zero when it is already in the long form, the long form
// when it was the short one. The element means the same; DER (X.690 10.1)
// allows only the shortest spelling.
func nonMinimal(b []byte) []byte {
	out := []byte{b[0]}
	if b[1] < 0x80 {
		out = append(out, 0x81, b[1])
		return append(out, b[2:]...)
	}
	n := int(b[1] & 0x7f)
	out = append(out, 0x80|byte(n+1), 0x00)
	return append(out, b[2:]...)
}

func TestDerExtentRefusesNonMinimalLengths(t *testing.T) {
	defer noCrash(t)
	for name, b := range map[string][]byte{
		"long form for 5":             append([]byte{0x7d, 0x81, 0x05}, make([]byte, 5)...),
		"long form for 0x7f":          append([]byte{0x7d, 0x81, 0x7f}, make([]byte, 0x7f)...),
		"a zero octet before 0x80":    append([]byte{0x7d, 0x82, 0x00, 0x80}, make([]byte, 0x80)...),
		"a zero octet before 0x0100":  append([]byte{0x7d, 0x83, 0x00, 0x01, 0x00}, make([]byte, 0x100)...),
		"four octets for a zero":      {0x7d, 0x84, 0, 0, 0, 0},
		"a zero octet for a zero len": {0x7d, 0x81, 0x00},
	} {
		if _, err := xDerExtent(b); err == nil || !strings.Contains(err.Error(), "non-minimal") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A KRB-CRED whose lengths are spelled in a longer form than DER allows is
// refused wherever the spelling is: the outer element, a field, a SEQUENCE OF.
func TestDescribeCredRefusesNonMinimalLengths(t *testing.T) {
	defer noCrash(t)
	now := time.Now()
	good := makeCred(t, now.Add(time.Hour), 0, true)
	if _, err := xDescribe(good, now); err != nil {
		t.Fatal(err)
	}
	f := credFields(t, good)

	outer := nonMinimal(good)
	field := f
	field[2] = nonMinimal(f[2])
	seq := f
	seq[2] = derTLV(0xa2, nonMinimal(derBody(f[2])))
	shortInLong := f
	shortInLong[0] = nonMinimal(f[0])
	for name, b := range map[string][]byte{
		"outer":        outer,
		"field":        assembleCred(field),
		"sequence of":  assembleCred(seq),
		"short as 0x8": assembleCred(shortInLong),
	} {
		_, err := xDescribe(b, now)
		if err == nil || !strings.Contains(err.Error(), "non-minimal") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// Names are shown with '@', '/' and '\' escaped the way RFC 4120 and MIT
// krb5 write them, and invisible or look-alike characters as \u escapes, so
// that one component cannot pass for two, or for another realm.
func TestSafeNameEscapes(t *testing.T) {
	r := func(c rune) string { return "a" + string(c) + "b" }
	u := func(c string) string { return "a\\u" + c + "b" }
	for in, want := range map[string]string{
		"alice":    "alice",
		"a@B":      `a\@B`,
		"krbtgt/X": `krbtgt\/X`,
		`a\b`:      `a\\b`,
		r(0x200b):  u("200b"), r(0x202e): u("202e"), r(0xa0): u("00a0"),
		r(0x3000): u("3000"), r(0x2028): u("2028"), r(0x2029): u("2029"), "a b": "a b",
		"a\x1b]0;x\x07": `a\u001b]0;x\u0007`,
		"a\xffb":        `a\xffb`,
		"é日本":           "é日本",
	} {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := safePrincipal([]string{"a/b", "c@d"}); got != `a\/b/c\@d` {
		t.Errorf("safePrincipal = %q", got)
	}
	// Text for a sentence keeps the characters a URL or a path needs, but
	// not the invisible ones.
	if got := safeText("https://x.example/a\\b@c" + string(rune(0x200b)) + " d" + string(rune(0xa0)) + "e"); got != `https://x.example/a\b@c\u200b d\u00a0e` {
		t.Errorf("safeText = %q", got)
	}
}

func TestSafeNameEscapesInvisibleLettersAndLookalikes(t *testing.T) {
	r := func(c rune) string { return "a" + string(c) + "b" }
	for _, c := range []rune{0x3164, 0x115f, 0x1160, 0xffa0, 0x2800, 0x34f,
		0xfe00, 0xfe0f, 0xe0100, 0x180b, 0x17b4, 0x17b5, 0x2065, 0xfff0} {
		want := fmt.Sprintf("a\\u%04xb", c)
		if c > 0xffff {
			want = fmt.Sprintf("a\\U%08xb", c)
		}
		if got := safeName(r(c)); got != want {
			t.Errorf("safeName(U+%04X) = %q, want %q", c, got, want)
		}
		// Invisible letters hide in a sentence too.
		if got := safeText(r(c)); got != want {
			t.Errorf("safeText(U+%04X) = %q, want %q", c, got, want)
		}
	}
	for _, c := range []rune{0xff20, 0xfe6b, 0xff0f, 0x2215, 0x2044, 0x29f8, 0xff3c, 0xfe68, 0x2216, 0x29f5, 0x29f9} {
		want := fmt.Sprintf("a\\u%04xb", c)
		if got := safeName(r(c)); got != want {
			t.Errorf("safeName(U+%04X) = %q, want %q", c, got, want)
		}
	}
	// A sentence may quote a URL with a fraction slash: only names are strict.
	if got := safeText(r(0x2215)); got != r(0x2215) {
		t.Errorf("safeText kept a look-alike as %q", got)
	}
}

func TestDescribeCredEscapesNameSeparators(t *testing.T) {
	now := time.Now()
	b := makeCredFor(t, now.Add(time.Hour), 0, true, "a@EVIL.ORG/x\\y"+string(rune(0x200b))+string(rune(0x202e))+string(rune(0xa0)))
	info, err := xDescribe(b, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := `a\@EVIL.ORG\/x\\y\u200b\u202e\u00a0`; info.Client != want {
		t.Fatalf("Client = %q, want %q", info.Client, want)
	}
	if info.Realm != "EXAMPLE.ORG" || info.Service != "krbtgt/EXAMPLE.ORG" {
		t.Fatalf("%+v", info)
	}
}

// Every refusal below is an error that says why, not a panic that the
// decoder's recover happens to turn into one.
func TestCheckShapeRefusesShortInput(t *testing.T) {
	defer noCrash(t)
	for name, b := range map[string][]byte{
		"nothing":        nil,
		"a tag":          {0x76},
		"a short header": {0x76, 0x82, 0x01},
	} {
		err := xCheckShape(b, shKRBCred, 0)
		if err == nil || !strings.Contains(err.Error(), "truncated") && !strings.Contains(err.Error(), "bad length") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A field whose header is cut short, and a SEQUENCE OF element likewise.
	cut := derTLV(0x76, derTLV(0x30, []byte{0xa0}))
	if err := xCheckShape(cut, shKRBCred, 0); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("a cut field: err = %v", err)
	}
	now := time.Now()
	f := credFields(t, makeCred(t, now.Add(time.Hour), 0, true))
	f[2] = derTLV(0xa2, derTLV(0x30, []byte{0x30}))
	if _, err := xDescribe(assembleCred(f), now); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("a cut SEQUENCE OF element: err = %v", err)
	}
}

// The EncKrbCredPart must hold exactly one TicketInfo, and it a session key.
func TestDescribeCredTicketInfoCount(t *testing.T) {
	defer noCrash(t)
	now := time.Now()
	good := makeCred(t, now.Add(time.Hour), 0, true)
	var k messages.KRBCred
	if err := k.Unmarshal(good); err != nil {
		t.Fatal(err)
	}
	// 7d { 30 { a0 { 30 { info... } } } }
	infos := derBody(derBody(derBody(derBody(k.EncPart.Cipher))))
	f := credFields(t, good)
	for n, want := range map[int]string{0: "does not match", 2: "does not match"} {
		var all []byte
		for range n {
			all = append(all, infos...)
		}
		f[3] = encPartField(derTLV(0x7d, derTLV(0x30, derTLV(0xa0, derTLV(0x30, all)))))
		_, err := xDescribe(assembleCred(f), now)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d infos: err = %v, want %q", n, err, want)
		}
	}
	if _, err := xDescribe(makeCred(t, now.Add(time.Hour), 0, false), now); err == nil || !strings.Contains(err.Error(), "no session key") {
		t.Errorf("no key: err = %v", err)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func okResponse(r *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

// The transport rules of fetchTGT, one at a time.
func TestFetchTGTRequestAndIssuerRules(t *testing.T) {
	defer noCrash(t)
	var got *http.Request
	called := 0
	hc := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		called++
		got = r
		return okResponse(r, "cred"), nil
	})}
	ctx := context.Background()

	// https to a remote host is allowed; the trailing slash is not doubled;
	// the token goes in a Bearer header of a POST.
	b, err := xFetch(ctx, hc, "https://login.example.org/", "tok-1")
	if err != nil || !bytes.Equal(b, []byte("cred")) {
		t.Fatalf("b = %q, err = %v", b, err)
	}
	if got.Method != http.MethodPost || got.URL.String() != "https://login.example.org/kerberos/tgt" ||
		got.Header.Get("Authorization") != "Bearer tok-1" {
		t.Fatalf("request: %s %s %v", got.Method, got.URL, got.Header)
	}
	// Plain http to loopback is allowed.
	for _, iss := range []string{"http://127.0.0.1:9", "http://localhost:9/", "http://[::1]:9"} {
		if _, err := xFetch(ctx, hc, iss, "t"); err != nil {
			t.Errorf("%s: %v", iss, err)
		}
	}
	// Anything else is refused before a request is made.
	called = 0
	for _, iss := range []string{"http://login.example.org", "http://127.0.0.1.example.org", "ftp://login.example.org", "login.example.org", "http://[::1", "", "https://%zz"} {
		_, err := xFetch(ctx, hc, iss, "t")
		if err == nil || !strings.Contains(err.Error(), "an https URL") {
			t.Errorf("%q: err = %v", iss, err)
		}
	}
	if called != 0 {
		t.Errorf("%d requests went out for refused issuers", called)
	}
	// A request that cannot be built is an error (a nil context).
	var nilCtx context.Context
	if _, err := xFetch(nilCtx, hc, "https://login.example.org", "t"); err == nil || called != 0 {
		t.Errorf("a nil context: err = %v, requests = %d", err, called)
	}
}

func TestFetchTGTTransportFailures(t *testing.T) {
	defer noCrash(t)
	ctx := context.Background()
	// The connection cannot be made.
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	if _, err := xFetch(ctx, http.DefaultClient, url, "t"); err == nil {
		t.Error("a closed port answered")
	}
	// The answer is cut short: the length says 100 bytes, 10 come.
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.Write([]byte("0123456789"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer cut.Close()
	if b, err := xFetch(ctx, cut.Client(), cut.URL, "t"); err == nil {
		t.Errorf("a cut answer was taken for %q", b)
	}
	// A refusal says so, and nothing of its body is a ticket.
	no := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer no.Close()
	if b, err := xFetch(ctx, no.Client(), no.URL, "t"); err == nil || !strings.Contains(err.Error(), "issued no ticket") || b != nil {
		t.Errorf("a 403: b = %q, err = %v", b, err)
	}
	// A redirect is not followed and the token does not travel with it.
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") }))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	if _, err := xFetch(ctx, redir.Client(), redir.URL, "secret"); err == nil || leaked != "" {
		t.Errorf("redirect: err = %v, leaked %q", err, leaked)
	}
}

// The x-functions below run the code under test and turn a panic into an
// error naming it, so that a guard that is missing fails an assertion on its
// message instead of crashing the test (a panic red is luck, not a test).
// crashes counts the calls that crashed instead of answering: a crash is
// not a refusal, and noCrash fails the test that saw one.
var crashes []string

func noCrash(t *testing.T) {
	t.Helper()
	if len(crashes) > 0 {
		t.Errorf("the code crashed instead of answering: %v", crashes)
		crashes = nil
	}
}

func recovered[T any](f func() (T, error)) (v T, err error) {
	defer func() {
		if r := recover(); r != nil {
			crashes = append(crashes, fmt.Sprint(r))
			err = fmt.Errorf("crashed: %v", r)
		}
	}()
	return f()
}

func xDerExtent(b []byte) (int, error) {
	return recovered(func() (int, error) { return derExtent(b) })
}

func xCheckShape(b []byte, sh *shape, depth int) error {
	_, err := recovered(func() (int, error) { return 0, checkShape(b, sh, depth) })
	return err
}

func xDescribe(b []byte, now time.Time) (credInfo, error) {
	return recovered(func() (credInfo, error) { return describeCred(b, now) })
}

func xFetch(ctx context.Context, hc *http.Client, issuer, access string) ([]byte, error) {
	return recovered(func() ([]byte, error) { return fetchTGT(ctx, hc, issuer, access) })
}
