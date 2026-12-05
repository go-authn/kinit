package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/jcmturner/gokrb5/v8/messages"
)

// panicCred is a KRB-CRED whose [2] tickets field holds one content byte:
// gokrb5 messages/Ticket.go reads byte 1 of it and panics with "index out of
// range [1] with length 1" (go-authn audit 2026-12-04).
var panicCred = []byte{
	0x76, 0x1c, // [APPLICATION 22]
	0x30, 0x1a, // SEQUENCE
	0xa0, 0x03, 0x02, 0x01, 0x05, // [0] pvno 5
	0xa1, 0x03, 0x02, 0x01, 0x16, // [1] msg-type 22
	0xa2, 0x01, 0x00, // [2] tickets: one content byte
	0xa3, 0x0b, 0x30, 0x09, // [3] enc-part
	0xa0, 0x03, 0x02, 0x01, 0x00, // etype 0
	0xa2, 0x02, 0x04, 0x00, // cipher, empty
}

func TestDescribeCredRefusesADecoderPanic(t *testing.T) {
	_, err := describeCred(panicCred, time.Unix(1_700_000_000, 0))
	if err == nil {
		t.Fatal("a malformed KRB-CRED was accepted")
	}
	if !strings.Contains(err.Error(), "not a KRB-CRED") {
		t.Fatalf("error = %v", err)
	}
}

// A well-formed KRB-CRED whose etype-0 EncKrbCredPart is not one is refused,
// not trusted.
func TestDescribeCredRefusesAMalformedEncKrbCredPart(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := makeCred(t, now.Add(time.Hour), 0, true)
	var k messages.KRBCred
	if err := k.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(b, k.EncPart.Cipher)
	if i < 0 || b[i] != 0x7d {
		t.Fatal("cannot find the EncKrbCredPart in the fixture")
	}
	b[i] = 0x7e // wrong [APPLICATION] tag
	_, err := describeCred(b, now)
	if err == nil || !strings.Contains(err.Error(), "EncKrbCredPart") {
		t.Fatalf("err = %v", err)
	}
}

func TestSafeUnmarshalRecovers(t *testing.T) {
	err := safeUnmarshal(func([]byte) error { var s []byte; _ = s[1]; return nil }, nil)
	if err == nil || !strings.Contains(err.Error(), "decoder panic") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzDescribeCred(f *testing.F) {
	f.Add(panicCred)
	f.Add([]byte{})
	f.Add([]byte{0x76, 0x00})
	f.Add(makeCred(f, time.Unix(1_700_000_000, 0).Add(time.Hour), 0, true))
	f.Add(makeCredFor(f, time.Unix(1_700_000_000, 0).Add(time.Hour), 0, true, "a\x1b[2Jb"))
	f.Fuzz(func(t *testing.T, b []byte) {
		info, err := describeCred(b, time.Unix(1_700_000_000, 0))
		if err != nil {
			return
		}
		for _, s := range []string{info.Client, info.Realm, info.Service} {
			if strings.ContainsFunc(s, unicode.IsControl) {
				t.Fatalf("a control character in %q", s)
			}
		}
	})
}
