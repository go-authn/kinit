// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxCredSize is the largest KRB-CRED this tool reads, from a file or from a
// provider: 64 KiB, the cap fetchTGT already puts on the provider's answer. A
// real TGT with a PAC is a few KiB. gokrb5's ASN.1 decoders allocate up to
// about 230 times their input (measured), so this bound is what keeps a hostile .kirbi from
// exhausting memory; it is enforced at the root (describeCred, readCredFile) so
// that no caller can skip it.
const maxCredSize = 64 << 10

// readCredFile reads a KRB-CRED file, refusing one over maxCredSize before it
// is held in memory: a stat check for a regular file, and a LimitReader for
// everything else (a device, a FIFO, a file that grows while it is read).
func readCredFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() && fi.Size() > maxCredSize {
		return nil, fmt.Errorf("%s: %d bytes, a KRB-CRED is at most %d", path, fi.Size(), maxCredSize)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCredSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxCredSize {
		return nil, fmt.Errorf("%s: more than %d bytes, a KRB-CRED is at most %d", path, maxCredSize, maxCredSize)
	}
	return b, nil
}

// derExtent returns the length of the one DER element at the start of b (tag,
// length and content), so that a caller can refuse bytes after it. A KRB-CRED
// is one [APPLICATION 22] element (RFC 4120 5.8.1) and ASN.1 DER has no
// trailing data, so anything after the element is not part of the message: a
// decoder that ignores it lets a second, unchecked payload ride along (and
// injectCred hands the whole file to the logon session).
func derExtent(b []byte) (int, error) {
	if len(b) < 2 {
		return 0, errors.New("truncated")
	}
	if b[0]&0x1f == 0x1f {
		return 0, errors.New("high tag numbers are not used here")
	}
	l := int(b[1])
	hdr := 2
	if l >= 0x80 {
		n := l & 0x7f
		if n == 0 {
			return 0, errors.New("indefinite length is not DER")
		}
		if n > 4 || len(b) < 2+n {
			return 0, errors.New("bad length")
		}
		// DER (X.690 10.1) takes the shortest length encoding: no leading
		// zero octet, and the long form only from 128 up. Two spellings of
		// one length would let a second reader see another element.
		if b[2] == 0 || (n == 1 && b[2] < 0x80) {
			return 0, errors.New("non-minimal length is not DER")
		}
		l = 0
		for _, c := range b[2 : 2+n] {
			l = l<<8 | int(c)
		}
		hdr += n
	}
	if l < 0 || l > len(b)-hdr {
		return 0, errors.New("length exceeds the data")
	}
	return hdr + l, nil
}

// safeText makes text printable on a terminal: control characters (C0, DEL,
// C1), format characters (bidi overrides, zero-width) and spaces other than
// U+0020 (no-break, em space...) are written as \u escapes, and invalid UTF-8
// as \x. Line and paragraph separators too. The text may come from a ticket
// the provider (or a file) controls, and an ESC in it would drive the
// terminal. Backslash, '@' and '/' are left alone: this is for sentences
// (error lines) that hold URLs and paths. A principal name goes through
// safeName.
func safeText(s string) string { return escapeText(s, false) }

// safeName is safeText for one component of a principal name or for a realm,
// which a caller joins with '/' and '@': those two and backslash are escaped
// too, so that a component "a@B" or "krbtgt/X" cannot pass for two
// components, or for another realm, in what is displayed.
func safeName(s string) string { return escapeText(s, true) }

// safePrincipal shows a principal's components as name/name, each escaped.
func safePrincipal(components []string) string {
	out := make([]string, len(components))
	for i, c := range components {
		out[i] = safeName(c)
	}
	return strings.Join(out, "/")
}

// invisibleLetter reports the characters that draw nothing yet are not
// control or format characters: the combining grapheme joiner, the Hangul
// fillers and the Braille blank, plus every code point Unicode marks
// Other_Default_Ignorable or Variation_Selector (variation selectors, Khmer
// inherent vowels, Mongolian free variation selectors, unassigned ones).
func invisibleLetter(r rune) bool {
	switch r {
	case 0x034f, 0x115f, 0x1160, 0x3164, 0xffa0, 0x2800:
		return true
	}
	// Every other default-ignorable code point (the variation selectors, the
	// Khmer inherent vowels, the Mongolian free variation selectors, unassigned
	// ones) draws nothing either.
	return unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Variation_Selector, r)
}

// separatorLookalike reports the characters that look like the name
// separators @, / and \ (fullwidth and small forms, division and set-minus
// signs, fraction and big solidus).
func separatorLookalike(r rune) bool {
	switch r {
	case 0xff20, 0xfe6b, // @
		0xff0f, 0x2215, 0x2044, 0x29f8, // /
		0xff3c, 0xfe68, 0x2216, 0x29f5, 0x29f9: // \
		return true
	}
	return false
}

func escapeText(s string, name bool) string {
	var sb strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&sb, `\x%02x`, s[i])
		case name && (r == '@' || r == '/' || r == '\\'):
			// The escape of RFC 4120 and MIT's krb5: backslash, then the character.
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case invisibleLetter(r) || (name && separatorLookalike(r)) ||
			(unicode.Is(unicode.Zs, r) && r != ' ') ||
			unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ':
			if r > 0xffff {
				fmt.Fprintf(&sb, `\U%08x`, r)
			} else {
				fmt.Fprintf(&sb, `\u%04x`, r)
			}
		default:
			sb.WriteString(s[i : i+n])
		}
		i += n
	}
	return sb.String()
}
