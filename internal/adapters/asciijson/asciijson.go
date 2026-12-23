/*
 * @file asciijson.go
 * @brief Writes text of the watched system as JSON strings made only of printable ASCII characters.
 * @author Santiago Caicedo
 */

// Package asciijson writes JSON strings that are safe to look at.
//
// JSON allows any character but the first control ones in a string. A terminal
// acts on some of the others, and some change the order of the text around
// them. File names and arguments are chosen by whoever is being watched.
package asciijson

import "unicode/utf16"

// AppendString appends s, which must be valid UTF-8, as a JSON string
// made only of printable ASCII characters.
func AppendString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	escape := func(dst []byte, u rune) []byte {
		return append(dst, '\\', 'u', hex[u>>12&0xf], hex[u>>8&0xf], hex[u>>4&0xf], hex[u&0xf])
	}
	dst = append(dst, '"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			dst = append(dst, '\\', byte(r))
		case r >= 0x20 && r < 0x7f:
			dst = append(dst, byte(r))
		case r == '\n':
			dst = append(dst, '\\', 'n')
		case r == '\r':
			dst = append(dst, '\\', 'r')
		case r == '\t':
			dst = append(dst, '\\', 't')
		case r < 0x10000:
			dst = escape(dst, r)
		default:
			hi, lo := utf16.EncodeRune(r)
			dst = escape(escape(dst, hi), lo)
		}
	}
	return append(dst, '"')
}
