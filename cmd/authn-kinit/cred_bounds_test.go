// SPDX-License-Identifier: BSD-3-Clause

package main

import (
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
	if err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("err = %v", err)
	}
	if d := m1.TotalAlloc - m0.TotalAlloc; d > 1<<20 {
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
