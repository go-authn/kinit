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
// real TGT with a PAC is a few KiB. gokrb5's ASN.1 decoders allocate about 140
// times their input, so this bound is what keeps a hostile .kirbi from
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

// refuseTrailing is nil when b is exactly one DER element.
func refuseTrailing(b []byte) error {
	n, err := derExtent(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return fmt.Errorf("%d trailing bytes after the message", len(b)-n)
	}
	return nil
}

// safeText makes a name printable on a terminal: control characters (C0, DEL,
// C1) and format characters (bidi overrides, zero-width) are written as \u
// escapes, and invalid UTF-8 as \x. A principal comes from a ticket the
// provider (or a file) controls, and an ESC in it would drive the terminal.
func safeText(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&sb, `\x%02x`, s[i])
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ':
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
