package unifi

import (
	"encoding/base64"
	"net/http"
	"testing"
)

func jwt(claimJSON string) string {
	return "hdr." + base64.RawURLEncoding.EncodeToString([]byte(claimJSON)) + ".sig"
}

func TestCSRFFromJWTCookie(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		cookies []*http.Cookie
		want    string
	}{
		{"UOS_TOKEN valid", []*http.Cookie{{Name: "UOS_TOKEN", Value: jwt(`{"csrfToken":"abc"}`)}}, "abc"},
		{"TOKEN valid", []*http.Cookie{{Name: "TOKEN", Value: jwt(`{"csrfToken":"xyz"}`)}}, "xyz"},
		{"wrong cookie name", []*http.Cookie{{Name: "OTHER", Value: jwt(`{"csrfToken":"abc"}`)}}, ""},
		{"one-part value", []*http.Cookie{{Name: "TOKEN", Value: "nodots"}}, ""},
		{"bad base64", []*http.Cookie{{Name: "TOKEN", Value: "hdr.@@@.sig"}}, ""},
		{"missing claim", []*http.Cookie{{Name: "TOKEN", Value: jwt(`{"foo":"bar"}`)}}, ""},
		{"no cookies", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if got := csrfFromJWTCookie(c.cookies); got != c.want {
				t.Errorf("csrfFromJWTCookie = %q, want %q", got, c.want)
			}
		})
	}
}
