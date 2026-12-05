// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"slices"
)

// The gokrb5 decoder (gofork asn1) is lenient in ways a hostile ticket can use
// to carry a second payload that this tool then hands to the logon session:
// it ignores everything after the first child of an explicit tag, ignores whole
// extra elements at the end of a SEQUENCE, and skips the header inside a
// Ticket's [2] without looking at its tag. A generic "constructed elements are
// exactly filled" walk cannot see those, because the junk is itself well-formed
// DER. So the message is checked against the RFC 4120 shape: every field, in
// order, nothing else, and no byte after the element.
//
// A shape is one of: a leaf (any primitive element, whose content is opaque), a
// SEQUENCE of named context-tagged fields, a SEQUENCE OF one element shape, or an
// APPLICATION tag around one element.

// maxDERDepth bounds the recursion; the real schema is under ten deep and
// 64 KiB cannot nest deeper than this anyway, but a stack should not be the
// thing that says so.
const maxDERDepth = 64

type shape struct {
	app    byte    // APPLICATION number, with tag byte 0x60|app, one child
	fields []field // SEQUENCE { [n] ... }
	elem   *shape  // SEQUENCE OF
	leaf   bool
	tags   []byte // leaf: the accepted tag bytes; none = any primitive
	child  *shape // for app
}

type field struct {
	num int
	opt bool
	sh  *shape
}

// A leaf names the universal tag(s) the decoder accepts for it. This is what
// closes the last hole: gofork asn1 treats an optional explicit field whose
// inner tag does not match as ABSENT, rewinds, and then never reads the rest of
// the SEQUENCE, so a leaf of the wrong primitive type hides everything after it
// (found by both reviews of c86b4db).
var (
	// shLeaf is any primitive element; the production schemas do not use it.
	shLeaf = &shape{leaf: true}

	shInt  = &shape{leaf: true, tags: []byte{0x02}}
	shOct  = &shape{leaf: true, tags: []byte{0x04}}
	shBits = &shape{leaf: true, tags: []byte{0x03}}
	shTime = &shape{leaf: true, tags: []byte{0x18}}
	// A Kerberos string: GeneralString, and the other string types the
	// decoder takes for a string field (gofork asn1.go parseField).
	shStr = &shape{leaf: true, tags: []byte{0x1b, 0x16, 0x0c, 0x13, 0x14}}

	shEncData = &shape{fields: []field{{0, false, shInt}, {1, true, shInt}, {2, false, shOct}}}
	shPName   = &shape{fields: []field{{0, false, shInt}, {1, false, &shape{elem: shStr}}}}
	shTicket  = &shape{app: 1, child: &shape{fields: []field{
		{0, false, shInt}, {1, false, shStr}, {2, false, shPName}, {3, false, shEncData},
	}}}
	shKRBCred = &shape{app: 22, child: &shape{fields: []field{
		{0, false, shInt}, {1, false, shInt}, {2, false, &shape{elem: shTicket}}, {3, false, shEncData},
	}}}

	shHostAddr = &shape{fields: []field{{0, false, shInt}, {1, false, shOct}}}
	shEncKey   = &shape{fields: []field{{0, false, shInt}, {1, false, shOct}}}
	shCredInfo = &shape{fields: []field{
		{0, false, shEncKey}, {1, true, shStr}, {2, true, shPName}, {3, true, shBits},
		{4, true, shTime}, {5, true, shTime}, {6, true, shTime}, {7, true, shTime},
		{8, true, shStr}, {9, true, shPName}, {10, true, &shape{elem: shHostAddr}},
	}}
	shEncKrbCredPart = &shape{app: 29, child: &shape{fields: []field{
		{0, false, &shape{elem: shCredInfo}}, {1, true, shInt}, {2, true, shTime}, {3, true, shInt},
		{4, true, shHostAddr}, {5, true, shHostAddr},
	}}}
)

// checkShape is nil when b is exactly one element of shape sh.
func checkShape(b []byte, sh *shape, depth int) error {
	if depth > maxDERDepth {
		return fmt.Errorf("nested too deeply")
	}
	n, err := derExtent(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return fmt.Errorf("%d trailing bytes after the element", len(b)-n)
	}
	hdr := hdrLen(b)
	body := b[hdr:]
	switch {
	case sh.leaf:
		if b[0]&0x20 != 0 {
			return fmt.Errorf("tag %#x: a primitive element was expected", b[0])
		}
		if len(sh.tags) > 0 && !slices.Contains(sh.tags, b[0]) {
			return fmt.Errorf("tag %#x: one of %x was expected", b[0], sh.tags)
		}
		return nil
	case sh.child != nil:
		if b[0] != 0x60|sh.app {
			return fmt.Errorf("tag %#x: [APPLICATION %d] was expected", b[0], sh.app)
		}
		return checkShape(body, sh.child, depth+1)
	case sh.elem != nil:
		if b[0] != 0x30 {
			return fmt.Errorf("tag %#x: a SEQUENCE was expected", b[0])
		}
		for rest := body; len(rest) > 0; {
			m, err := derExtent(rest)
			if err != nil {
				return err
			}
			if err := checkShape(rest[:m], sh.elem, depth+1); err != nil {
				return err
			}
			rest = rest[m:]
		}
		return nil
	}
	if b[0] != 0x30 {
		return fmt.Errorf("tag %#x: a SEQUENCE was expected", b[0])
	}
	rest := body
	for _, f := range sh.fields {
		if len(rest) > 0 && rest[0] == 0xa0|byte(f.num) {
			m, err := derExtent(rest)
			if err != nil {
				return err
			}
			// The explicit tag holds exactly one element.
			if err := checkShape(rest[hdrLen(rest):m], f.sh, depth+1); err != nil {
				return err
			}
			rest = rest[m:]
			continue
		}
		if !f.opt {
			return fmt.Errorf("field [%d] is missing", f.num)
		}
	}
	if len(rest) > 0 {
		return fmt.Errorf("%d bytes of unknown fields at the end of a SEQUENCE", len(rest))
	}
	return nil
}

// hdrLen is the length of the tag and length octets of the element at the
// start of b, which derExtent has already accepted.
func hdrLen(b []byte) int {
	if b[1] >= 0x80 {
		return 2 + int(b[1]&0x7f)
	}
	return 2
}
