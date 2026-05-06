package lark

import (
	"strings"
	"testing"
)

func TestSanitizeNext_Valid(t *testing.T) {
	cases := []string{
		"/settings/profile",
		"/a?b=1",
		"/",
		"/deep/path/with/slashes",
		"/path.with-allowed_chars/?q=1&r=2",
		"/encoded%2Fpath",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			if got := SanitizeNext(in); got != in {
				t.Fatalf("SanitizeNext(%q) = %q, want %q", in, got, in)
			}
		})
	}
}

func TestSanitizeNext_Invalid(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"protocol-relative double slash", "//evil.com"},
		{"protocol-relative backslash", `/\evil.com`},
		{"http", "http://evil.com"},
		{"https", "https://evil.com"},
		{"javascript", "javascript:alert(1)"},
		{"data", "data:text/html,xxx"},
		{"empty", ""},
		{"single space", " "},
		{"relative", "relative/path"},
		{"only query", "?just=query"},
		{"only fragment", "#fragment"},
		{"contains space", "/path with space"},
		{"newline", "/\nwithnewline"},
		{"too long", "/" + strings.Repeat("a", 512)}, // 513 total
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeNext(tc.in); got != "" {
				t.Fatalf("SanitizeNext(%q) = %q, want \"\"", tc.in, got)
			}
		})
	}
}

func TestSanitizeNext_BoundaryLength(t *testing.T) {
	at512 := "/" + strings.Repeat("a", 511) // exactly 512 chars
	if len(at512) != 512 {
		t.Fatalf("test setup: expected length 512, got %d", len(at512))
	}
	if got := SanitizeNext(at512); got != at512 {
		t.Fatalf("SanitizeNext(len 512) rejected; want passthrough, got %q", got)
	}
}
