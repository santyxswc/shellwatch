/*
 * @file asciijson_test.go
 * @brief Tests and fuzz target of the JSON strings made only of printable ASCII characters.
 * @author Santiago Caicedo
 */

package asciijson

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// printable reports whether every byte is a printable ASCII character.
func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func TestStringsAreWrittenInPrintableASCII(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{name: "empty", in: "", want: `""`},
		{name: "plain", in: "/usr/bin/nc -l 4444", want: `"/usr/bin/nc -l 4444"`},
		{name: "quote and backslash", in: `a"b\c`, want: `"a\"b\\c"`},
		{name: "characters that HTML gives a meaning", in: "<&>", want: `"<&>"`},
		{name: "line feed, return and tab", in: "a\nb\rc\td", want: `"a\nb\rc\td"`},
		{name: "other control characters", in: "\x00\b\f\x1b\x1f\x7f", want: `"\u0000\u0008\u000c\u001b\u001f\u007f"`},
		{name: "beyond ASCII", in: "\u00e9\u009b\u202e\uffff", want: `"\u00e9\u009b\u202e\uffff"`},
		{name: "beyond the first plane", in: "\U00010000\U0001f600", want: `"\ud800\udc00\ud83d\ude00"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AppendString(nil, tt.in)
			if string(got) != tt.want {
				t.Errorf("AppendString(%q) = %s, want %s", tt.in, got, tt.want)
			}
			var back string
			if err := json.Unmarshal(got, &back); err != nil || back != tt.in {
				t.Errorf("read back %q, %v, want %q", back, err, tt.in)
			}
		})
	}
}

func TestTheStringIsAppendedToWhatIsThere(t *testing.T) {
	if got := AppendString([]byte("x="), "y"); string(got) != `x="y"` {
		t.Errorf("AppendString = %s", got)
	}
}

func FuzzAppendString(f *testing.F) {
	for _, s := range []string{"", "plain", "a\"\\\n\x1b\x7f", "\u202e\U0001f600", "\xff\xfe"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := AppendString(nil, s)
		if !printable(got) {
			t.Fatalf("not printable ASCII: %q", got)
		}
		var back string
		if err := json.Unmarshal(got, &back); err != nil {
			t.Fatalf("not a JSON string: %s: %v", got, err)
		}
		if utf8.ValidString(s) && back != s {
			t.Fatalf("read back %q, want %q", back, s)
		}
	})
}
