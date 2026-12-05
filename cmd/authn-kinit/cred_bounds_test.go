// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// A file over the bound is refused from its size, before anything is read:
// the file here is sparse (4 GiB, no blocks), the memory limit is 64 MiB, and
// the allocation is measured, so a ReadFile would fail the test rather than
// pass slowly.
func TestReadCredFileRefusesABomb(t *testing.T) {
	old := debug.SetMemoryLimit(64 << 20)
	defer debug.SetMemoryLimit(old)
	p := filepath.Join(t.TempDir(), "bomb.kirbi")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(4 << 30); err != nil {
		f.Close()
		t.Skipf("no sparse files here: %v", err)
	}
	f.Close()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, err = readCredFile(p)
	runtime.ReadMemStats(&m1)
	// The stat check speaks, not the LimitReader: "4294967296 bytes".
	if err == nil || !strings.Contains(err.Error(), "4294967296 bytes") {
		t.Fatalf("err = %v", err)
	}
	if d := m1.TotalAlloc - m0.TotalAlloc; d > 16<<10 {
		t.Fatalf("refusing allocated %d bytes", d)
	}
}

// A non-regular or growing source is bounded by the LimitReader, not the stat.
func TestReadCredFileBoundsWithoutAStat(t *testing.T) {
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Skip("no /dev/zero")
	}
	if _, err := readCredFile("/dev/zero"); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadCredFileAcceptsTheLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ok.kirbi")
	if err := os.WriteFile(p, make([]byte, maxCredSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readCredFile(p); err != nil || len(b) != maxCredSize {
		t.Fatalf("len %d, err %v", len(b), err)
	}
}

// describeCred is the root: a caller that skips readCredFile is bound too.
func TestDescribeCredRefusesOversize(t *testing.T) {
	_, err := describeCred(make([]byte, maxCredSize+1), time.Now())
	if err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("err = %v", err)
	}
}

// RFC 4120 5.8.1: a KRB-CRED is one DER element. Bytes after it are refused,
// whether after the message or after the EncKrbCredPart.
func TestDescribeCredRefusesTrailingBytes(t *testing.T) {
	now := time.Now()
	good := makeCred(t, now.Add(time.Hour), 0, true)
	if _, err := describeCred(good, now); err != nil {
		t.Fatal(err)
	}
	for _, tail := range [][]byte{{0}, []byte("second payload")} {
		_, err := describeCred(append(append([]byte{}, good...), tail...), now)
		if err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Errorf("tail %q: err = %v", tail, err)
		}
	}
}

func TestRefuseTrailingEncPart(t *testing.T) {
	if err := refuseTrailing([]byte{0x7d, 0x02, 0x30, 0x00}); err != nil {
		t.Fatal(err)
	}
	if err := refuseTrailing([]byte{0x7d, 0x02, 0x30, 0x00, 0x00}); err == nil {
		t.Fatal("trailing byte accepted")
	}
	for _, b := range [][]byte{nil, {0x7d}, {0x7d, 0x80}, {0x7d, 0x85, 1, 2, 3, 4, 5}, {0x7d, 0x05}, {0x7f, 0x00}} {
		if err := refuseTrailing(b); err == nil {
			t.Errorf("%x accepted", b)
		}
	}
}

func TestSafeText(t *testing.T) {
	for in, want := range map[string]string{
		"alice@univ.example": "alice@univ.example",
		"é日本":                "é日本",
		"a\x1b[2Jb":          `a\u001b[2Jb`,
		"a\x07\x7fb":         `a\u0007\u007fb`,
		"a\u009bb":           `a\u009bb`,
		"a‮b":                "a\\u202eb",
		"a\xffb":             `a\xffb`,
		"a\U000e0001b":       `a\U000e0001b`,
	} {
		if got := safeText(in); got != want {
			t.Errorf("safeText(%q) = %q, want %q", in, got, want)
		}
	}
}

// An ESC in the client principal never reaches the output raw.
func TestDescribeCredEscapesControlBytes(t *testing.T) {
	now := time.Now()
	b := makeCredFor(t, now.Add(time.Hour), 0, true, "al\x1b]0;pwned\x07ice")
	info, err := describeCred(b, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(info.Client, "\x1b\x07") || info.Client != `al\u001b]0;pwned\u0007ice` {
		t.Fatalf("Client = %q", info.Client)
	}
}

func TestReadCredFileErrors(t *testing.T) {
	if _, err := readCredFile(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing file: err = %v", err)
	}
	// A directory opens and stats as non-regular, and reading it fails.
	if _, err := readCredFile(t.TempDir()); err == nil {
		t.Fatal("a directory was read")
	}
}

func TestDerExtentMessages(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		want string
	}{
		{nil, "truncated"},
		{[]byte{0x7d}, "truncated"},
		{[]byte{0x7d, 0x80}, "indefinite"},
		{[]byte{0x7d, 0x85, 1, 2, 3, 4, 5}, "bad length"},
		{[]byte{0x7d, 0x82, 1}, "bad length"},
		{[]byte{0x7d, 0x05}, "exceeds"},
		{[]byte{0x7d, 0x81, 0x05, 1}, "exceeds"},
		{[]byte{0x7d, 0x84, 0xff, 0xff, 0xff, 0xff}, "exceeds"},
		{[]byte{0x7f, 0x00}, "high tag"},
	} {
		if _, err := derExtent(c.b); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%x: err = %v, want %q", c.b, err, c.want)
		}
	}
	if n, err := derExtent([]byte{0x7d, 0x81, 0x02, 1, 2, 3}); err != nil || n != 5 {
		t.Errorf("long form: n = %d, err = %v", n, err)
	}
	// Both sides of the two length guards: the shortest valid elements.
	for b, want := range map[string]int{"\x7d\x00": 2, "\x7d\x81\x00": 3, "\x7d\x84\x00\x00\x00\x01\x09": 7} {
		if n, err := derExtent([]byte(b)); err != nil || n != want {
			t.Errorf("%x: n = %d, err = %v, want %d", b, n, err, want)
		}
	}
}

// Bytes after the EncKrbCredPart, inside the cipher, are refused too.
func TestDescribeCredRefusesTrailingBytesInTheEncPart(t *testing.T) {
	now := time.Now()
	b := makeCredTail(t, now.Add(time.Hour), 0, true, "alice", []byte{0, 0})
	_, err := describeCred(b, now)
	if err == nil || !strings.Contains(err.Error(), "EncKrbCredPart: 2 trailing") {
		t.Fatalf("err = %v", err)
	}
}

// The provider's answer over the bound is refused, not truncated.
func TestFetchTGTRefusesAnOversizeAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, maxCredSize+1))
	}))
	defer srv.Close()
	_, err := fetchTGT(context.Background(), srv.Client(), srv.URL, "tok")
	if err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("err = %v", err)
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, maxCredSize))
	}))
	defer srv2.Close()
	if b, err := fetchTGT(context.Background(), srv2.Client(), srv2.URL, "tok"); err != nil || len(b) != maxCredSize {
		t.Fatalf("len %d, err %v", len(b), err)
	}
}

func TestErrorLineEscapes(t *testing.T) {
	got := errorLine(errors.New("refused: \x1b[31mred\x07"))
	if got != `authn-kinit: refused: \u001b[31mred\u0007` {
		t.Fatalf("%q", got)
	}
}

// derBody returns the content of the one element b.
func derBody(b []byte) []byte {
	hdr := 2
	if b[1] >= 0x80 {
		hdr += int(b[1] & 0x7f)
	}
	return b[hdr:]
}

// gokrb5's decoder ignores bytes left at the end of a SEQUENCE or of an
// explicit tag, so the check walks the whole tree (review of #19).
func TestDescribeCredRefusesTrailingBytesInsideTheMessage(t *testing.T) {
	now := time.Now()
	good := makeCred(t, now.Add(time.Hour), 0, true)
	// Well-formed DER junk: the decoder skips these too, so only a shape
	// check sees them (second review of #19).
	junk := derTLV(0x04, []byte("payload that rides along 123456"))
	seq := derBody(good)
	// After the SEQUENCE, inside [APPLICATION 22].
	inApp := derTLV(0x76, append(append([]byte{}, seq...), junk...))
	// After the last field, inside the SEQUENCE: a loose element, and an
	// unknown [9] field.
	inSeq := derTLV(0x76, derTLV(0x30, append(append([]byte{}, derBody(seq)...), junk...)))
	inSeq9 := derTLV(0x76, derTLV(0x30, append(append([]byte{}, derBody(seq)...), derTLV(0xa9, junk)...)))
	// Raw junk behind the Ticket's inner SEQUENCE, with [2] made primitive so
	// that a walk of constructed elements never enters it.
	body := derBody(seq)
	var off int
	for off = 0; body[off] != 0xa2; {
		n, err := derExtent(body[off:])
		if err != nil {
			t.Fatal(err)
		}
		off += n
	}
	n2, _ := derExtent(body[off:])
	prim := append([]byte{}, body[:off]...)
	prim = append(prim, derTLV(0xa2, derTLV(0x04, []byte("not der at all, 39 bytes of raw junk!!")))...)
	prim = append(prim, body[off+n2:]...)
	primitiveTickets := derTLV(0x76, derTLV(0x30, prim))
	for name, b := range map[string][]byte{
		"in the application tag": inApp, "in the sequence": inSeq, "unknown field": inSeq9,
		"primitive tickets": primitiveTickets,
	} {
		if _, err := describeCred(b, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := describeCred(good, now); err != nil {
		t.Fatal(err)
	}
}

func TestStrictDERDepth(t *testing.T) {
	b := []byte{0x04, 0x00}
	for i := 0; i < maxDERDepth+2; i++ {
		b = derTLV(0xa0, b)
	}
	if err := refuseTrailing(b); err == nil || !strings.Contains(err.Error(), "deeply") {
		t.Fatalf("err = %v", err)
	}
	ok := []byte{0x04, 0x00}
	for i := 0; i < 3; i++ {
		ok = derTLV(0xa0, ok)
	}
	if err := refuseTrailing(ok); err != nil {
		t.Fatal(err)
	}
	if err := refuseTrailing(derTLV(0xa0, []byte{0x04, 0x00, 0x05})); err == nil {
		t.Fatal("a stray byte inside a constructed element was accepted")
	}
	// A child whose own length overruns its parent: the child's error speaks.
	if err := refuseTrailing(derTLV(0xa0, []byte{0x04, 0x05, 1})); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("overrunning child: err = %v", err)
	}
	if err := refuseTrailing(nil); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("empty: err = %v", err)
	}
}

func TestCheckShape(t *testing.T) {
	i := derTLV(0x02, []byte{1})
	o := derTLV(0x04, []byte{1})
	ok := derTLV(0x30, append(derTLV(0xa0, i), derTLV(0xa1, o)...))
	if err := checkShape(ok, shHostAddr, 0); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"extra element in a field": derTLV(0x30, append(derTLV(0xa0, append(append([]byte{}, i...), o...)), derTLV(0xa1, o)...)),
		"unknown field":            derTLV(0x30, append(append(derTLV(0xa0, i), derTLV(0xa1, o)...), derTLV(0xa2, o)...)),
		"missing field":            derTLV(0x30, derTLV(0xa0, i)),
		"fields out of order":      derTLV(0x30, append(derTLV(0xa1, o), derTLV(0xa0, i)...)),
		"constructed leaf":         derTLV(0x30, append(derTLV(0xa0, derTLV(0x30, nil)), derTLV(0xa1, o)...)),
		"not a sequence":           derTLV(0x31, nil),
	} {
		if err := checkShape(b, shHostAddr, 0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := checkShape(ok, &shape{app: 1, child: shHostAddr}, 0); err == nil {
		t.Error("wrong application tag accepted")
	}
}
