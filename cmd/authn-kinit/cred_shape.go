// SPDX-License-Identifier: BSD-3-Clause

package main

import "fmt"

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
	child  *shape // for app
}

type field struct {
	num int
	opt bool
	sh  *shape
}

var (
	shLeaf = &shape{leaf: true}

	shEncData = &shape{fields: []field{{0, false, shLeaf}, {1, true, shLeaf}, {2, false, shLeaf}}}
	shPName   = &shape{fields: []field{{0, false, shLeaf}, {1, false, &shape{elem: shLeaf}}}}
	shTicket  = &shape{app: 1, child: &shape{fields: []field{
		{0, false, shLeaf}, {1, false, shLeaf}, {2, false, shPName}, {3, false, shEncData},
	}}}
	shKRBCred = &shape{app: 22, child: &shape{fields: []field{
		{0, false, shLeaf}, {1, false, shLeaf}, {2, false, &shape{elem: shTicket}}, {3, false, shEncData},
	}}}

	shHostAddr = &shape{fields: []field{{0, false, shLeaf}, {1, false, shLeaf}}}
	shEncKey   = &shape{fields: []field{{0, false, shLeaf}, {1, false, shLeaf}}}
	shCredInfo = &shape{fields: []field{
		{0, false, shEncKey}, {1, true, shLeaf}, {2, true, shPName}, {3, true, shLeaf},
		{4, true, shLeaf}, {5, true, shLeaf}, {6, true, shLeaf}, {7, true, shLeaf},
		{8, true, shLeaf}, {9, true, shPName}, {10, true, &shape{elem: shHostAddr}},
	}}
	shEncKrbCredPart = &shape{app: 29, child: &shape{fields: []field{
		{0, false, &shape{elem: shCredInfo}}, {1, true, shLeaf}, {2, true, shLeaf}, {3, true, shLeaf},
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
