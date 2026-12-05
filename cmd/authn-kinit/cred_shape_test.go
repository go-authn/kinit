// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"
)

// An error deep inside a shape comes out at the top, from every kind of node.
func TestCheckShapeNestedErrors(t *testing.T) {
	o := derTLV(0x04, []byte{1})
	bad := derTLV(0x30, nil) // a constructed element where a leaf is wanted
	seqOf := &shape{elem: shLeaf}
	app := &shape{app: 1, child: shLeaf}
	fld := &shape{fields: []field{{0, false, shLeaf}}}
	for name, c := range map[string]struct {
		b  []byte
		sh *shape
	}{
		"bad element in a SEQUENCE OF":  {derTLV(0x30, append(append([]byte{}, o...), bad...)), seqOf},
		"overrunning element in SEQ OF": {derTLV(0x30, []byte{0x04, 0x09, 1}), seqOf},
		"bad child of an APPLICATION":   {derTLV(0x61, bad), app},
		"bad content of a field":        {derTLV(0x30, derTLV(0xa0, bad)), fld},
		"overrunning field":             {derTLV(0x30, []byte{0xa0, 0x09, 1}), fld},
	} {
		if err := checkShape(c.b, c.sh, 0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The error speaks for the guard that fired, not for a neighbour.
	for name, c := range map[string]struct {
		b    []byte
		sh   *shape
		want string
	}{
		"wrong APPLICATION tag":    {derTLV(0x62, derTLV(0x04, nil)), app, "APPLICATION 1"},
		"SEQUENCE OF wrong tag":    {derTLV(0x31, o), seqOf, "SEQUENCE was expected"},
		"fields wrong tag":         {derTLV(0x31, derTLV(0xa0, o)), fld, "SEQUENCE was expected"},
		"element overruns":         {derTLV(0x30, []byte{0x04, 0x09, 1}), seqOf, "exceeds"},
		"constructed leaf":         {derTLV(0x30, nil), shLeaf, "primitive"},
		"field content overruns":   {derTLV(0x30, []byte{0xa0, 0x09, 1}), fld, "exceeds"},
		"unknown field at the end": {derTLV(0x30, append(derTLV(0xa0, o), derTLV(0xa1, o)...)), fld, "unknown fields"},
	} {
		if err := checkShape(c.b, c.sh, 0); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	if err := checkShape(o, shLeaf, maxDERDepth+1); err == nil {
		t.Error("depth bound not enforced")
	}
}
