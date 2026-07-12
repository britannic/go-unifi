package unifi_test

import (
	"context"
	"net/http"
	"testing"
)

func TestLoginCapturesCSRFFromJWTCookie(t *testing.T) {
	t.Parallel()

	c, _ := newMockClient(t, mockOpts{
		loginCookie: &http.Cookie{Name: "UOS_TOKEN", Value: jwtWith("abc")},
		// no loginCSRFHeader => forces the JWT-cookie fallback
	})
	if err := c.Login(context.Background(), "u", "p"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if got := c.CSRFToken(); got != "abc" {
		t.Errorf("CSRFToken after login = %q, want abc (from JWT cookie)", got)
	}
}

func TestLoginCSRFHeaderBeatsJWTCookie(t *testing.T) {
	t.Parallel()

	c, lastCSRF := newMockClient(t, mockOpts{
		loginCSRFHeader: "hdr-token",
		loginCookie:     &http.Cookie{Name: "UOS_TOKEN", Value: jwtWith("cookie-token")},
	})
	if err := c.Login(context.Background(), "u", "p"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if got := c.CSRFToken(); got != "hdr-token" {
		t.Errorf("CSRFToken = %q, want hdr-token (header wins over cookie)", got)
	}
	// Prove the header value is what a subsequent state-changing POST sends.
	_ = c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd")
	if *lastCSRF != "hdr-token" {
		t.Errorf("stamgr POST sent X-Csrf-Token=%q, want hdr-token", *lastCSRF)
	}
}
