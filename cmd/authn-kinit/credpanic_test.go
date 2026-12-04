package main

import (
	"strings"
	"testing"
	"time"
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
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = describeCred(b, time.Unix(1_700_000_000, 0))
	})
}
