// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"
)

// gofork asn1 reads an optional explicit field whose inner tag does not match
// as ABSENT and then ignores the rest of the SEQUENCE, so an optional leaf of
// the wrong primitive type hides a payload (both reviews of c86b4db). Every
// typed leaf refuses every other universal type.
func TestCheckShapeLeafTypes(t *testing.T) {
	payload := []byte("SMUGGLED-PAYLOAD-THE-DECODER-NEVER-READS")
	leaves := []struct {
		name string
		sh   *shape
		ok   byte
	}{
		{"INTEGER", shInt, 0x02}, {"OCTET STRING", shOct, 0x04}, {"BIT STRING", shBits, 0x03},
		{"GeneralizedTime", shTime, 0x18}, {"GeneralString", shStr, 0x1b},
	}
	for _, l := range leaves {
		if err := checkShape(derTLV(l.ok, []byte{0}), l.sh, 0); err != nil {
			t.Errorf("%s: %v", l.name, err)
		}
		for _, other := range []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x18, 0x1b, 0x80} {
			if other == l.ok {
				continue
			}
			err := checkShape(derTLV(other, payload), l.sh, 0)
			if other == 0x1b && l.sh == shStr {
				continue
			}
			if err == nil || !strings.Contains(err.Error(), "was expected") {
				t.Errorf("%s accepted tag %#x: %v", l.name, other, err)
			}
		}
	}
	// The other string types the decoder takes for a Kerberos string.
	for _, tag := range []byte{0x16, 0x0c, 0x13, 0x14} {
		if err := checkShape(derTLV(tag, []byte("a")), shStr, 0); err != nil {
			t.Errorf("string tag %#x: %v", tag, err)
		}
	}
	// In place: srealm [8] as an OCTET STRING after the end time, and a nonce
	// as an OCTET STRING in the EncKrbCredPart.
	key := derTLV(0xa0, derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{1})), derTLV(0xa1, derTLV(0x04, []byte{1}))...)))
	info := derTLV(0x30, append(append([]byte{}, key...), derTLV(0xa8, derTLV(0x04, payload))...))
	if err := checkShape(info, shCredInfo, 0); err == nil {
		t.Error("an OCTET STRING srealm was accepted")
	}
	good := derTLV(0x30, key)
	part := derTLV(0x7d, derTLV(0x30, append(derTLV(0xa0, derTLV(0x30, good)), derTLV(0xa1, derTLV(0x04, payload))...)))
	if err := checkShape(part, shEncKrbCredPart, 0); err == nil {
		t.Error("an OCTET STRING nonce was accepted")
	}
	okPart := derTLV(0x7d, derTLV(0x30, append(derTLV(0xa0, derTLV(0x30, good)), derTLV(0xa1, derTLV(0x02, []byte{7}))...)))
	if err := checkShape(okPart, shEncKrbCredPart, 0); err != nil {
		t.Errorf("a valid part: %v", err)
	}
}
