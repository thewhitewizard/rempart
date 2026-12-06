package crowdsec

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLAPI mimics the subset of the CrowdSec LAPI that Rempart uses.
func fakeLAPI(t *testing.T) (*httptest.Server, *atomic.Int32, *[]map[string]any) {
	t.Helper()
	logins := &atomic.Int32{}
	posted := &[]map[string]any{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/watchers/login", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		if in["machine_id"] != "rempart" || in["password"] != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		logins.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"code": 200, "token": "jwt-1", "expire": time.Now().Add(time.Hour).Format(time.RFC3339)})
	})
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer jwt-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	alert := `{
		"id": 42, "created_at": "2026-12-04T10:00:00Z", "start_at": "2026-12-04T09:59:30Z", "stop_at": "2026-12-04T10:00:00Z",
		"scenario": "crowdsecurity/http-sensitive-files", "scenario_version": "0.3", "message": "Ip 203.0.113.9 performed ...",
		"events_count": 6, "simulated": false, "machine_id": "crowdsec-host",
		"meta": [{"key": "target_fqdn", "value": "[\"ardoise.example.org\"]"}],
		"source": {"ip": "203.0.113.9", "scope": "Ip", "value": "203.0.113.9", "cn": "NL", "as_name": "Example Hosting B.V.", "as_number": "64500"},
		"decisions": [{"id": 7, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.9", "scenario": "crowdsecurity/http-sensitive-files", "duration": "3h12m5.5s"},
		              {"id": 8, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "203.0.113.9", "scenario": "x", "duration": "-1h2m"}],
		"events": [{"timestamp": "2026-12-04T09:59:31Z", "meta": [{"key": "target_fqdn", "value": "ardoise.example.org"}, {"key": "http_path", "value": "/.env"}, {"key": "http_verb", "value": "GET"}, {"key": "http_status", "value": "200"}]}]
	}`
	mux.HandleFunc("GET /v1/alerts", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("include_capi") != "false" {
			t.Errorf("include_capi should be false, got %q", r.URL.Query().Get("include_capi"))
		}
		io.WriteString(w, "["+alert+"]")
	}))
	mux.HandleFunc("GET /v1/alerts/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "42" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, alert)
	}))
	mux.HandleFunc("POST /v1/alerts", auth(func(w http.ResponseWriter, r *http.Request) {
		var in []map[string]any
		json.NewDecoder(r.Body).Decode(&in)
		*posted = append(*posted, in...)
		io.WriteString(w, `["43"]`)
	}))
	mux.HandleFunc("DELETE /v1/decisions/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"nbDeleted":"1"}`)
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, logins, posted
}

func TestLAPIClient(t *testing.T) {
	srv, logins, posted := fakeLAPI(t)
	l := NewLAPI(srv.URL+"/", "rempart", "secret", "test")
	ctx := context.Background()

	alerts, err := l.Alerts(ctx, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("want 1 alert, got %d", len(alerts))
	}
	a := alerts[0]
	if a.Kind != KindBan || a.Source.Country != "NL" || a.Source.ASName != "Example Hosting B.V." {
		t.Errorf("bad alert mapping: %+v", a)
	}
	if len(a.Targets) != 1 || a.Targets[0].Host != "ardoise.example.org" || a.Targets[0].URI != "/.env" || a.Targets[0].Status != "200" {
		t.Errorf("bad targets: %+v", a.Targets)
	}
	if a.Events != nil {
		t.Errorf("list should not carry events")
	}

	ds, err := l.ActiveDecisions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 1 || ds[0].ID != 7 {
		t.Errorf("expired decision should be filtered out, got %+v", ds)
	}
	if until := time.Until(ds[0].ExpiresAt); until < 3*time.Hour || until > 4*time.Hour {
		t.Errorf("bad expiry: %v", until)
	}

	full, err := l.Alert(ctx, 42)
	if err != nil || len(full.Events) != 1 {
		t.Fatalf("detail: %v %+v", err, full)
	}
	if _, err := l.Alert(ctx, 1); err != ErrNotFound {
		t.Errorf("want ErrNotFound, got %v", err)
	}

	if err := l.AddDecision(ctx, NewDecision{Value: "203.0.113.10", Scope: "Ip", Type: "ban", Duration: "4h0m0s", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if len(*posted) != 1 {
		t.Fatalf("want 1 posted alert")
	}
	dec := (*posted)[0]["decisions"].([]any)[0].(map[string]any)
	if dec["value"] != "203.0.113.10" || dec["duration"] != "4h0m0s" || dec["type"] != "ban" {
		t.Errorf("bad posted decision: %v", dec)
	}
	if err := l.DeleteDecision(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if n := logins.Load(); n != 1 {
		t.Errorf("token should be reused, got %d logins", n)
	}
}

func TestLAPIBadCredentials(t *testing.T) {
	srv, _, _ := fakeLAPI(t)
	l := NewLAPI(srv.URL, "rempart", "wrong", "test")
	if err := l.Ping(context.Background()); err == nil {
		t.Fatal("expected login error")
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"4h": 4 * time.Hour, "7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("%s: got %v %v", in, got, err)
		}
	}
	if _, err := ParseDuration("xd"); err == nil {
		t.Error("xd should fail")
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Alert{
		KindWAF:    {Scenario: "local/waf-observation"},
		KindInfo:   {Scenario: "crowdsecurity/http-probing"},
		KindBan:    {Scenario: "crowdsecurity/ssh-bf", Decisions: []Decision{{Origin: "crowdsec"}}},
		KindManual: {Scenario: "manual", Decisions: []Decision{{Origin: "cscli"}}},
	}
	for want, a := range cases {
		classify(&a)
		if a.Kind != want {
			t.Errorf("%s: got %s", a.Scenario, a.Kind)
		}
	}
}
