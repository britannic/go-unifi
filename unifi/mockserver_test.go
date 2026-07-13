package unifi_test

import (
	"encoding/base64"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"

	"github.com/britannic/go-unifi/unifi"
)

// jwtWith builds a fake JWT ("hdr.<payload>.sig") whose payload encodes csrfToken.
func jwtWith(csrf string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"csrfToken":"` + csrf + `"}`))
	return "hdr." + payload + ".sig"
}

type mockOpts struct {
	loginCSRFHeader string       // if set, login response sends X-Csrf-Token
	loginCookie     *http.Cookie // if set, login response sets this cookie
	stamgrStatus    int          // stamgr HTTP status (0 => 200)
	stamgrBody      string       // stamgr JSON body ("" => rc:ok + 1 user)
}

// newMockClient starts a mock UniFiOS controller and returns a Client ready for
// Login plus a pointer that captures the X-Csrf-Token header seen on the last
// stamgr POST.
func newMockClient(t *testing.T, opts mockOpts) (*unifi.Client, *string) {
	t.Helper()
	lastStamgrCSRF := new(string)
	mux := http.NewServeMux()
	// setAPIUrlStyle probes GET / and treats 200 as the UniFiOS proxy style.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if opts.loginCSRFHeader != "" {
			w.Header().Set("X-Csrf-Token", opts.loginCSRFHeader)
		}
		if opts.loginCookie != nil {
			http.SetCookie(w, opts.loginCookie)
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"server_version":"9.0.0"}}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/cmd/stamgr", func(w http.ResponseWriter, r *http.Request) {
		*lastStamgrCSRF = r.Header.Get("X-Csrf-Token")
		if opts.stamgrStatus != 0 && opts.stamgrStatus != http.StatusOK {
			w.WriteHeader(opts.stamgrStatus)
		}
		body := opts.stamgrBody
		if body == "" {
			body = `{"meta":{"rc":"ok"},"data":[{}]}`
		}
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	hc := srv.Client()
	jar, _ := cookiejar.New(nil)
	hc.Jar = jar
	c := &unifi.Client{}
	if err := c.SetHTTPClient(hc); err != nil {
		t.Fatalf("SetHTTPClient: %v", err)
	}
	if err := c.SetBaseURL(srv.URL); err != nil {
		t.Fatalf("SetBaseURL: %v", err)
	}
	return c, lastStamgrCSRF
}
