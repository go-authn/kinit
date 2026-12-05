// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/messages"
)

// credFields splits a KRB-CRED into its four context-tagged fields.
func credFields(t *testing.T, b []byte) [4][]byte {
	t.Helper()
	var out [4][]byte
	// derBody of the APPLICATION gives the SEQUENCE; of the SEQUENCE, the fields.
	rest := derBody(derBody(b))
	for i := range out {
		n, err := derExtent(rest)
		if err != nil {
			t.Fatal(err)
		}
		out[i], rest = rest[:n], rest[n:]
	}
	return out
}

func assembleCred(f [4][]byte) []byte {
	var body []byte
	for _, x := range f {
		body = append(body, x...)
	}
	return derTLV(0x76, derTLV(0x30, body))
}

func encPartField(cipher []byte) []byte {
	return derTLV(0xa3, derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{0})), derTLV(0xa2, derTLV(0x04, cipher))...)))
}

// Messages that have the RFC 4120 shape but that the decoder refuses, or that
// do not hold exactly one ticket, are refused with the stage that said so.
func TestDescribeCredRefusesWhatTheDecoderRefuses(t *testing.T) {
	now := time.Now()
	good := makeCred(t, now.Add(time.Hour), 0, true)
	f := credFields(t, good)

	// pvno as an INTEGER too large for an int: the shape accepts it.
	bad := f
	bad[0] = derTLV(0xa0, derTLV(0x02, []byte{0x7f, 1, 2, 3, 4, 5, 6, 7, 8, 9}))
	if _, err := describeCred(assembleCred(bad), now); err == nil || !strings.Contains(err.Error(), "not a KRB-CRED") {
		t.Fatalf("pvno: err = %v", err)
	}

	// No ticket, two tickets.
	none := f
	none[2] = derTLV(0xa2, derTLV(0x30, nil))
	if _, err := describeCred(assembleCred(none), now); err == nil || !strings.Contains(err.Error(), "0 tickets") {
		t.Fatalf("no ticket: err = %v", err)
	}
	one := derBody(derBody(f[2]))
	two := f
	two[2] = derTLV(0xa2, derTLV(0x30, append(append([]byte{}, one...), one...)))
	if _, err := describeCred(assembleCred(two), now); err == nil || !strings.Contains(err.Error(), "2 tickets") {
		t.Fatalf("two tickets: err = %v", err)
	}

	// An EncKrbCredPart of the right shape that the decoder cannot read: the
	// session key's type as an OCTET STRING.
	key := derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{0x7f, 1, 2, 3, 4, 5, 6, 7, 8, 9})), derTLV(0xa1, derTLV(0x04, []byte{1}))...))
	info := derTLV(0x30, derTLV(0xa0, key))
	part := derTLV(0x7d, derTLV(0x30, derTLV(0xa0, derTLV(0x30, info))))
	badPart := f
	badPart[3] = encPartField(part)
	if _, err := describeCred(assembleCred(badPart), now); err == nil || !strings.Contains(err.Error(), "EncKrbCredPart") {
		t.Fatalf("part: err = %v", err)
	}

	// An EncKrbCredPart with no ticket information, and with two.
	var k messages.KRBCred
	if err := k.Unmarshal(good); err != nil {
		t.Fatal(err)
	}
	oneInfo := derBody(derBody(derBody(derBody(k.EncPart.Cipher))))
	for _, n := range []int{0, 2} {
		var infos []byte
		for i := 0; i < n; i++ {
			infos = append(infos, oneInfo...)
		}
		p := derTLV(0x7d, derTLV(0x30, derTLV(0xa0, derTLV(0x30, infos))))
		x := f
		x[3] = encPartField(p)
		if _, err := describeCred(assembleCred(x), now); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("%d infos: err = %v", n, err)
		}
	}
}
