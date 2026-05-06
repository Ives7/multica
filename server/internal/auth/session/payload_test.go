package session

import "testing"

func TestDeriveLabel(t *testing.T) {
	cases := []struct {
		name string
		ua   string
		want string
	}{
		{"chrome on macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0", "Chrome on macOS"},
		{"safari on iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1", "Safari on iOS"},
		{"firefox on linux", "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/126.0", "Firefox on Linux"},
		{"edge wins over chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126 Edg/126", "Edge on Windows"},
		{"multica cli", "multica-cli/0.1.0 (darwin)", "Multica CLI on macOS"},
		{"empty UA", "", "Unknown device"},
		{"unknown short UA", "weirdUA/1.0", "weirdUA/1.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DeriveLabel(tc.ua); got != tc.want {
				t.Fatalf("DeriveLabel(%q) = %q, want %q", tc.ua, got, tc.want)
			}
		})
	}
}

func TestDeriveLabel_LongUA(t *testing.T) {
	ua := "very-long-totally-unknown-user-agent-string-much-longer-than-32-chars/9.9"
	got := DeriveLabel(ua)
	// Expect 32 leading chars + ellipsis (UTF-8: 3 bytes for U+2026).
	// Tolerate either rune-counted (33) or byte-counted (35) measurement.
	if len(got) > 35 {
		t.Fatalf("DeriveLabel did not truncate long UA: got %q (byte len %d)", got, len(got))
	}
}
