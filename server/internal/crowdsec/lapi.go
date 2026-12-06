package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LAPI talks to the CrowdSec Local API with machine (watcher) credentials.
// Credentials stay on the server: the browser never sees them.
type LAPI struct {
	base      string
	machineID string
	password  string
	userAgent string
	http      *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewLAPI returns a client for the LAPI at base. The LAPI rejects any User-Agent that is not
// name/version, hence the version of the binary.
func NewLAPI(base, machineID, password, version string) *LAPI {
	return &LAPI{
		base:      strings.TrimRight(base, "/"),
		machineID: machineID,
		password:  password,
		userAgent: "rempart/" + version,
		http:      &http.Client{Timeout: 20 * time.Second},
	}
}

func (l *LAPI) Name() string { return "lapi" }

func (l *LAPI) login(ctx context.Context) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.token != "" && time.Until(l.expires) > time.Minute {
		return l.token, nil
	}
	body, _ := json.Marshal(map[string]any{"machine_id": l.machineID, "password": l.password})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.base+"/v1/watchers/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", l.userAgent)
	resp, err := l.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("lapi login: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("lapi login: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token  string    `json:"token"`
		Expire time.Time `json:"expire"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("lapi login: %w", err)
	}
	l.token, l.expires = out.Token, out.Expire
	return l.token, nil
}

func (l *LAPI) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	for attempt := 0; attempt < 2; attempt++ {
		token, err := l.login(ctx)
		if err != nil {
			return err
		}
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		u := l.base + path
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, method, u, body)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", l.userAgent)
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := l.http.Do(req)
		if err != nil {
			return fmt.Errorf("lapi %s %s: %w", method, path, err)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			l.mu.Lock()
			l.token = ""
			l.mu.Unlock()
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return ErrNotFound
		}
		if resp.StatusCode >= 300 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("lapi %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		if out != nil {
			return json.NewDecoder(resp.Body).Decode(out)
		}
		return nil
	}
	return fmt.Errorf("lapi %s %s: unauthorized", method, path)
}

// --- raw LAPI models (subset) ---

type rawMeta struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type rawDecision struct {
	ID        int64  `json:"id"`
	Origin    string `json:"origin"`
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Scenario  string `json:"scenario"`
	Duration  string `json:"duration"`
	Simulated bool   `json:"simulated"`
}

type rawAlert struct {
	ID              int64         `json:"id"`
	CreatedAt       string        `json:"created_at"`
	StartAt         string        `json:"start_at"`
	StopAt          string        `json:"stop_at"`
	Scenario        string        `json:"scenario"`
	ScenarioVersion string        `json:"scenario_version"`
	Message         string        `json:"message"`
	EventsCount     int           `json:"events_count"`
	Simulated       bool          `json:"simulated"`
	MachineID       string        `json:"machine_id"`
	Meta            []rawMeta     `json:"meta"`
	Decisions       []rawDecision `json:"decisions"`
	Events          []struct {
		Timestamp string    `json:"timestamp"`
		Meta      []rawMeta `json:"meta"`
	} `json:"events"`
	Source struct {
		ASName    string  `json:"as_name"`
		ASNumber  string  `json:"as_number"`
		CN        string  `json:"cn"`
		IP        string  `json:"ip"`
		Latitude  float64 `json:"latitude"`
		Longitude float64 `json:"longitude"`
		Range     string  `json:"range"`
		Scope     string  `json:"scope"`
		Value     string  `json:"value"`
	} `json:"source"`
}

func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999 -0700 MST", "2006-01-02T15:04:05Z07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

var (
	hostKeys   = []string{"target_fqdn", "target_host", "http_host", "host"}
	uriKeys    = []string{"target_uri", "http_path", "uri", "request_uri"}
	methodKeys = []string{"http_verb", "method", "http_method"}
	ruleKeys   = []string{"rule_name", "appsec_rule", "rule"}
	statusKeys = []string{"http_status", "status"}
)

func first(m map[string]string, keys []string) string {
	for _, k := range keys {
		if v := m[k]; v != "" {
			return v
		}
	}
	return ""
}

func (r *rawAlert) toAlert(withEvents bool) Alert {
	a := Alert{
		ID:              r.ID,
		CreatedAt:       parseTime(r.CreatedAt),
		StartAt:         parseTime(r.StartAt),
		StopAt:          parseTime(r.StopAt),
		Scenario:        r.Scenario,
		ScenarioVersion: r.ScenarioVersion,
		Message:         r.Message,
		EventsCount:     r.EventsCount,
		Simulated:       r.Simulated,
		MachineID:       r.MachineID,
		Source: SourceInfo{
			IP: r.Source.IP, Range: r.Source.Range, Scope: r.Source.Scope, Value: r.Source.Value,
			Country: r.Source.CN, ASName: r.Source.ASName, ASNumber: r.Source.ASNumber,
			Latitude: r.Source.Latitude, Longitude: r.Source.Longitude,
		},
		Decisions: []Decision{},
	}
	if a.Source.IP == "" {
		a.Source.IP = a.Source.Value
	}
	if a.Source.ASNumber == "0" { // AS 0 = provider unknown to the GeoIP database
		a.Source.ASNumber, a.Source.ASName = "", ""
	}
	for _, d := range r.Decisions {
		a.Decisions = append(a.Decisions, d.toDecision(a))
	}

	// Targets: from events meta, falling back to the alert context (JSON-encoded lists).
	seen := map[Target]bool{}
	addTarget := func(t Target) {
		if t == (Target{}) || seen[t] || len(a.Targets) >= 50 {
			return
		}
		seen[t] = true
		a.Targets = append(a.Targets, t)
	}
	metas := make([]map[string]string, 0, len(r.Events))
	for _, e := range r.Events {
		m := map[string]string{}
		for _, kv := range e.Meta {
			m[kv.Key] = kv.Value
		}
		metas = append(metas, m)
		addTarget(Target{Host: hostOf(m), URI: first(m, uriKeys), Method: first(m, methodKeys), Rule: first(m, ruleKeys), Status: first(m, statusKeys)})
		if withEvents {
			a.Events = append(a.Events, Event{Timestamp: parseTime(e.Timestamp), Meta: m})
		}
	}
	if len(a.Targets) == 0 {
		ctxm := map[string]string{}
		for _, kv := range r.Meta {
			var vals []string
			if json.Unmarshal([]byte(kv.Value), &vals) == nil && len(vals) > 0 {
				ctxm[kv.Key] = vals[0]
			} else {
				ctxm[kv.Key] = kv.Value
			}
		}
		addTarget(Target{Host: hostOf(ctxm), URI: first(ctxm, uriKeys), Method: first(ctxm, methodKeys), Rule: first(ctxm, ruleKeys), Status: first(ctxm, statusKeys)})
	}
	classify(&a)
	enrich(&a, metas)
	return a
}

func (d rawDecision) toDecision(a Alert) Decision {
	out := Decision{
		ID: d.ID, AlertID: a.ID, Origin: d.Origin, Type: d.Type, Scope: d.Scope, Value: d.Value,
		Scenario: d.Scenario, Duration: d.Duration, Simulated: d.Simulated,
		Country: a.Source.Country, ASName: a.Source.ASName,
	}
	if dur, err := time.ParseDuration(d.Duration); err == nil {
		out.ExpiresAt = time.Now().Add(dur)
	}
	return out
}

func (l *LAPI) Alerts(ctx context.Context, since time.Duration) ([]Alert, error) {
	q := url.Values{}
	q.Set("since", fmt.Sprintf("%dh", int(since.Hours())))
	q.Set("include_capi", "false")
	q.Set("limit", "10000")
	var raw []rawAlert
	if err := l.do(ctx, http.MethodGet, "/v1/alerts", q, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(raw))
	for i := range raw {
		out = append(out, raw[i].toAlert(false))
	}
	return out, nil
}

func (l *LAPI) Alert(ctx context.Context, id int64) (*Alert, error) {
	var raw rawAlert
	if err := l.do(ctx, http.MethodGet, "/v1/alerts/"+strconv.FormatInt(id, 10), nil, nil, &raw); err != nil {
		return nil, err
	}
	a := raw.toAlert(true)
	return &a, nil
}

func (l *LAPI) ActiveDecisions(ctx context.Context) ([]Decision, error) {
	q := url.Values{}
	q.Set("has_active_decision", "true")
	q.Set("include_capi", "false")
	q.Set("limit", "10000")
	var raw []rawAlert
	if err := l.do(ctx, http.MethodGet, "/v1/alerts", q, nil, &raw); err != nil {
		return nil, err
	}
	out := []Decision{}
	for i := range raw {
		a := raw[i].toAlert(false)
		for _, d := range a.Decisions {
			if dur, err := time.ParseDuration(d.Duration); err == nil && dur > 0 {
				out = append(out, d)
			}
		}
	}
	return out, nil
}

func (l *LAPI) AddDecision(ctx context.Context, d NewDecision) error {
	now := time.Now().UTC().Format(time.RFC3339)
	reason := d.Reason
	if reason == "" {
		reason = "manual '" + d.Type + "' from rempart"
	}
	alert := map[string]any{
		"capacity":         0,
		"leakspeed":        "0",
		"events":           []any{},
		"events_count":     1,
		"message":          fmt.Sprintf("manual '%s' from '%s' (rempart)", d.Type, l.machineID),
		"scenario":         reason,
		"scenario_hash":    "",
		"scenario_version": "",
		"simulated":        false,
		"remediation":      true,
		"start_at":         now,
		"stop_at":          now,
		"source":           map[string]any{"scope": d.Scope, "value": d.Value},
		"decisions": []map[string]any{{
			"duration": d.Duration, "origin": "cscli", "scenario": reason,
			"scope": d.Scope, "type": d.Type, "value": d.Value,
		}},
	}
	return l.do(ctx, http.MethodPost, "/v1/alerts", nil, []any{alert}, nil)
}

func (l *LAPI) DeleteDecision(ctx context.Context, id int64) error {
	return l.do(ctx, http.MethodDelete, "/v1/decisions/"+strconv.FormatInt(id, 10), nil, nil, nil)
}

func (l *LAPI) Allowlists(ctx context.Context) ([]Allowlist, error) {
	q := url.Values{}
	q.Set("with_content", "true")
	var raw []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		CreatedAt   string `json:"created_at"`
		UpdatedAt   string `json:"updated_at"`
		Items       []struct {
			Value       string `json:"value"`
			Description string `json:"description"`
			Expiration  string `json:"expiration"`
			CreatedAt   string `json:"created_at"`
		} `json:"items"`
	}
	if err := l.do(ctx, http.MethodGet, "/v1/allowlists", q, nil, &raw); err != nil {
		return nil, err
	}
	out := []Allowlist{}
	for _, r := range raw {
		al := Allowlist{Name: r.Name, Description: r.Description, CreatedAt: parseTime(r.CreatedAt), UpdatedAt: parseTime(r.UpdatedAt), Items: []AllowlistItem{}}
		for _, it := range r.Items {
			item := AllowlistItem{Value: it.Value, Description: it.Description, CreatedAt: parseTime(it.CreatedAt)}
			if exp := parseTime(it.Expiration); !exp.IsZero() && exp.Year() > 1 {
				item.Expiration = &exp
			}
			al.Items = append(al.Items, item)
		}
		out = append(out, al)
	}
	return out, nil
}

func (l *LAPI) Ping(ctx context.Context) error {
	_, err := l.login(ctx)
	return err
}
