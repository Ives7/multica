package handler

import "testing"

func TestFrontendRedirectURL(t *testing.T) {
	t.Run("defaults to local web frontend", func(t *testing.T) {
		t.Setenv("FRONTEND_ORIGIN", "")

		if got := frontendRedirectURL("/"); got != "http://localhost:3000/" {
			t.Fatalf("frontendRedirectURL: want http://localhost:3000/, got %q", got)
		}
	})

	t.Run("uses configured frontend origin", func(t *testing.T) {
		t.Setenv("FRONTEND_ORIGIN", "http://localhost:3000")

		got := frontendRedirectURL("/auth/error?code=INVALID_STATE")
		want := "http://localhost:3000/auth/error?code=INVALID_STATE"
		if got != want {
			t.Fatalf("frontendRedirectURL: want %q, got %q", want, got)
		}
	})

	t.Run("trims trailing slash from configured origin", func(t *testing.T) {
		t.Setenv("FRONTEND_ORIGIN", "http://localhost:3000/")

		if got := frontendRedirectURL("/auth/handoff"); got != "http://localhost:3000/auth/handoff" {
			t.Fatalf("frontendRedirectURL: got %q", got)
		}
	})

	t.Run("falls back to root for invalid paths", func(t *testing.T) {
		t.Setenv("FRONTEND_ORIGIN", "http://localhost:3000")

		for _, path := range []string{"", "dashboard"} {
			if got := frontendRedirectURL(path); got != "http://localhost:3000/" {
				t.Fatalf("frontendRedirectURL(%q): got %q", path, got)
			}
		}
	})
}
