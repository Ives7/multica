package session

import "testing"

func TestSIDRegex(t *testing.T) {
	cases := []struct {
		name  string
		sid   string
		match bool
	}{
		{"exact 43 base64url", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCde", true},
		{"too short", "AbCdEfGhIj", false},
		{"too long", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdef", false},
		{"contains slash (not base64url)", "AbCdEfGhIjKlMnOpQr/tUvWxYz0123456789_-AbCde", false},
		{"contains plus", "AbCdEfGhIjKlMnOpQr+tUvWxYz0123456789_-AbCde", false},
		{"empty", "", false},
		{"contains space", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCd ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SIDRegex.MatchString(tc.sid); got != tc.match {
				t.Fatalf("SIDRegex(%q) = %v, want %v", tc.sid, got, tc.match)
			}
		})
	}
}

func TestGenerateSID_Length(t *testing.T) {
	for i := 0; i < 5; i++ {
		sid, err := GenerateSID()
		if err != nil {
			t.Fatalf("GenerateSID: %v", err)
		}
		if len(sid) != 43 {
			t.Errorf("len = %d, want 43 for sid %q", len(sid), sid)
		}
		if !SIDRegex.MatchString(sid) {
			t.Errorf("sid %q does not match SIDRegex", sid)
		}
	}
}

func TestGenerateSID_Unique(t *testing.T) {
	seen := make(map[string]struct{}, 100)
	for i := 0; i < 100; i++ {
		sid, err := GenerateSID()
		if err != nil {
			t.Fatalf("GenerateSID: %v", err)
		}
		if _, dup := seen[sid]; dup {
			t.Fatalf("duplicate sid in 100 generations: %q", sid)
		}
		seen[sid] = struct{}{}
	}
}
