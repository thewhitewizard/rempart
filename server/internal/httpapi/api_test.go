package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/thewhitewizard/rempart/server/internal/auth"
	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
	"github.com/thewhitewizard/rempart/server/internal/stats"
	"golang.org/x/crypto/bcrypt"
)

func newTestServer(t *testing.T) (http.Handler, *auth.Auth) {
	t.Helper()
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	a := auth.New("admin", hash, "", false)
	h := New(Config{
		Source: crowdsec.NewMock(),
		Auth:   a,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		UI:     fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}},
	})
	return h, a
}

func do(h http.Handler, method, path, body string, hdr map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:5555"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func login(t *testing.T, h http.Handler) *http.Cookie {
	w := do(h, "POST", "/api/auth/login", `{"user":"admin","password":"correct horse"}`, map[string]string{"X-Rempart": "1"}, nil)
	if w.Code != 200 {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "rempart_session" {
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Errorf("session cookie must be HttpOnly + SameSite=Strict")
			}
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func TestCSRFAndAuth(t *testing.T) {
	h, _ := newTestServer(t)
	if w := do(h, "POST", "/api/auth/login", `{}`, nil, nil); w.Code != http.StatusForbidden {
		t.Errorf("missing X-Rempart should be 403, got %d", w.Code)
	}
	if w := do(h, "POST", "/api/auth/login", `{}`, map[string]string{"X-Rempart": "1", "Origin": "https://evil.example"}, nil); w.Code != http.StatusForbidden {
		t.Errorf("foreign Origin should be 403, got %d", w.Code)
	}
	if w := do(h, "GET", "/api/stats", "", nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("stats without session should be 401, got %d", w.Code)
	}
	c := login(t, h)
	w := do(h, "GET", "/api/stats?window=24h", "", nil, c)
	if w.Code != 200 {
		t.Fatalf("stats: %d", w.Code)
	}
	if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("security headers missing")
	}
	var s stats.Stats
	json.Unmarshal(w.Body.Bytes(), &s)
	if len(s.Timeline) != 24 || s.Alerts == 0 {
		t.Errorf("unexpected stats: %d buckets, %d alerts", len(s.Timeline), s.Alerts)
	}
	sum := 0
	for _, b := range s.Timeline {
		sum += b.Bans + b.WAF + b.Others
	}
	if sum != s.Alerts {
		t.Errorf("timeline total %d != alerts %d", sum, s.Alerts)
	}
}

func TestLoginLockout(t *testing.T) {
	h, _ := newTestServer(t)
	for range auth.MaxFailures {
		do(h, "POST", "/api/auth/login", `{"user":"admin","password":"nope"}`, map[string]string{"X-Rempart": "1"}, nil)
	}
	w := do(h, "POST", "/api/auth/login", `{"user":"admin","password":"correct horse"}`, map[string]string{"X-Rempart": "1"}, nil)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("want 429 after %d failures, got %d", auth.MaxFailures, w.Code)
	}
}

func TestAddDecisionValidation(t *testing.T) {
	h, _ := newTestServer(t)
	c := login(t, h)
	hdr := map[string]string{"X-Rempart": "1"}
	cases := []struct {
		body string
		code int
	}{
		{`{"value":"203.0.113.7","duration":"4h"}`, 201},
		{`{"value":"2001:db8::1","duration":"7d"}`, 201},
		{`{"value":"203.0.113.0/24","duration":"1h"}`, 201},
		{`{"value":"10.0.0.0/8","duration":"1h"}`, 400},
		{`{"value":"not-an-ip","duration":"1h"}`, 400},
		{`{"value":"203.0.113.7","duration":"30s"}`, 400},
		{`{"value":"203.0.113.7","duration":"400d"}`, 400},
		{`{"value":"203.0.113.7","duration":"1h","type":"drop"}`, 400},
		{`{"value":"203.0.113.7","duration":"1h","reason":"<script>"}`, 400},
		{`{"value":"203.0.113.7","duration":"1h","reason":"after alert #12"}`, 201},
	}
	for _, tc := range cases {
		if w := do(h, "POST", "/api/decisions", tc.body, hdr, c); w.Code != tc.code {
			t.Errorf("%s: want %d, got %d (%s)", tc.body, tc.code, w.Code, w.Body)
		}
	}
}

func TestTOTPLogin(t *testing.T) {
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "Rempart", AccountName: "admin"})
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	a := auth.New("admin", hash, key.Secret(), true)
	h := csrf(http.HandlerFunc(a.HandleLogin))
	hdr := map[string]string{"X-Rempart": "1"}

	w := do(h, "POST", "/api/auth/login", `{"user":"admin","password":"correct horse"}`, hdr, nil)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "totpRequired") {
		t.Fatalf("password alone must ask for TOTP: %d %s", w.Code, w.Body)
	}
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	body := `{"user":"admin","password":"correct horse","code":"` + code + `"}`
	w = do(h, "POST", "/api/auth/login", body, hdr, nil)
	if w.Code != 200 {
		t.Fatalf("valid code refused: %d %s", w.Code, w.Body)
	}
	if c := w.Result().Cookies(); len(c) == 0 || !c[0].Secure {
		t.Error("cookie must be Secure when REMPART_COOKIE_SECURE=1")
	}
	if w = do(h, "POST", "/api/auth/login", body, hdr, nil); w.Code != 401 {
		t.Errorf("replayed code must be refused, got %d", w.Code)
	}
	if w = do(h, "POST", "/api/auth/login", `{"user":"admin","password":"correct horse","code":"000000"}`, hdr, nil); w.Code != 401 {
		t.Errorf("wrong code must be refused, got %d", w.Code)
	}
}
