package crowdsec

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mock generates a realistic week of CrowdSec activity, for development and demos.
// Addresses come from documentation ranges (RFC 5737 / RFC 3849): none is real.
type Mock struct {
	mu        sync.Mutex
	alerts    []Alert
	nextAlert int64
	nextDec   int64
	allow     []Allowlist
}

type mockAttacker struct {
	ip, country, asName, asNumber string
	lat, lon                      float64
}

type mockScenario struct {
	name    string
	weight  int
	ban     bool
	service string // http, ssh, appsec
	uris    []string
}

var mockScenarios = []mockScenario{
	{"crowdsecurity/http-probing", 20, true, "http", []string{"/admin", "/login.php", "/phpmyadmin/", "/api/v1/users", "/server-status", "/console"}},
	{"crowdsecurity/http-sensitive-files", 16, true, "http", []string{"/.env", "/.git/config", "/.aws/credentials", "/config.json", "/backup.sql", "/.DS_Store"}},
	{"crowdsecurity/ssh-bf", 12, true, "ssh", nil},
	{"crowdsecurity/ssh-slow-bf", 5, true, "ssh", nil},
	{"crowdsecurity/http-crawl-non_statics", 6, true, "http", []string{"/blog?page=1", "/search?q=a", "/tag/news", "/feed"}},
	{"crowdsecurity/http-bad-user-agent", 7, true, "http", []string{"/", "/robots.txt", "/sitemap.xml"}},
	{"crowdsecurity/http-wordpress-scan", 6, true, "http", []string{"/wp-login.php", "/wp-admin/", "/xmlrpc.php", "/wp-content/plugins/"}},
	{"crowdsecurity/CVE-2017-9841", 3, true, "http", []string{"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"}},
	{"crowdsecurity/http-cve-2021-41773", 2, true, "http", []string{"/cgi-bin/.%2e/.%2e/.%2e/etc/passwd"}},
	{"local/waf-observation", 22, false, "appsec", nil},
}

var mockWAFRules = []struct{ rule, uri, method string }{
	{"crowdsecurity/vpatch-git-config", "/.git/config", "GET"},
	{"crowdsecurity/vpatch-env-access", "/.env", "GET"},
	{"crowdsecurity/generic-wordpress-uploads-php", "/wp-content/uploads/x.php", "GET"},
	{"crowdsecurity/vpatch-CVE-2017-9841", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "POST"},
	{"crowdsecurity/generic-sqli", "/api/teams/42/scenes?name=select%20the%20best", "PUT"},
	{"crowdsecurity/generic-xss", "/api/comments", "POST"},
	{"crowdsecurity/vpatch-CVE-2023-22515", "/server-info.action", "GET"},
}

var mockHosts = []string{"ardoise.example.org", "blog.example.org", "memos.example.org", "app.example.org", "status.example.org", "docs.example.org", "git.example.org"}

var mockGeo = []struct {
	country, asName, asNumber string
	lat, lon                  float64
	weight                    int
}{
	{"US", "DIGITALOCEAN-ASN", "14061", 40.7, -74.0, 14},
	{"CN", "Chinanet", "4134", 31.2, 121.5, 12},
	{"NL", "Example Hosting B.V.", "64500", 52.4, 4.9, 9},
	{"DE", "Hetzner Online GmbH", "24940", 50.1, 8.7, 8},
	{"FR", "OVH SAS", "16276", 48.9, 2.3, 6},
	{"RU", "JSC Selectel", "49505", 55.8, 37.6, 7},
	{"SG", "Tencent Building, Kejizhongyi Avenue", "132203", 1.35, 103.8, 6},
	{"BR", "Claro NXT Telecomunicacoes", "28573", -23.5, -46.6, 4},
	{"IN", "Bharti Airtel Ltd.", "9498", 19.1, 72.9, 4},
	{"VN", "VNPT Corp", "45899", 21.0, 105.8, 3},
	{"GB", "Amazon.com, Inc.", "16509", 51.5, -0.1, 4},
	{"KR", "Korea Telecom", "4766", 37.6, 127.0, 3},
	{"BG", "Neterra Ltd.", "34224", 42.7, 23.3, 2},
}

var mockUAs = []string{
	"Mozilla/5.0 (compatible; zgrab/0.x)",
	"python-requests/2.32.3",
	"Go-http-client/1.1",
	"curl/8.5.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
	"Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
}

func NewMock() *Mock {
	m := &Mock{nextAlert: 1, nextDec: 1}
	r := rand.New(rand.NewPCG(1206, 2026))
	now := time.Now()

	// Attacker pool: some recidivists that come back several times.
	var pool []mockAttacker
	totalGeo := 0
	for _, g := range mockGeo {
		totalGeo += g.weight
	}
	for i := 0; i < 140; i++ {
		pick := r.IntN(totalGeo)
		g := mockGeo[0]
		for _, c := range mockGeo {
			if pick < c.weight {
				g = c
				break
			}
			pick -= c.weight
		}
		var ip string
		switch i % 7 {
		case 0, 1, 2:
			ip = fmt.Sprintf("203.0.113.%d", 1+i)
		case 3, 4:
			ip = fmt.Sprintf("198.51.100.%d", 1+i)
		case 5:
			ip = fmt.Sprintf("192.0.2.%d", 1+i)
		default:
			ip = fmt.Sprintf("2001:db8:%x::%x", 0x10+i, 1+r.IntN(250))
		}
		pool = append(pool, mockAttacker{ip, g.country, g.asName, g.asNumber, g.lat + r.Float64() - 0.5, g.lon + r.Float64() - 0.5})
	}

	totalSc := 0
	for _, s := range mockScenarios {
		totalSc += s.weight
	}
	pickScenario := func() mockScenario {
		p := r.IntN(totalSc)
		for _, s := range mockScenarios {
			if p < s.weight {
				return s
			}
			p -= s.weight
		}
		return mockScenarios[0]
	}

	// ~380 alerts over 7 days, busier in the last day and at night (UTC).
	const n = 380
	for i := 0; i < n; i++ {
		var age time.Duration
		if r.IntN(100) < 35 {
			age = time.Duration(r.Float64() * float64(24*time.Hour))
		} else {
			age = time.Duration(r.Float64() * float64(7*24*time.Hour))
		}
		created := now.Add(-age)
		att := pool[int(r.ExpFloat64()*18)%len(pool)]
		sc := pickScenario()
		m.alerts = append(m.alerts, m.build(r, created, att, sc, now))
	}
	sort.Slice(m.alerts, func(i, j int) bool { return m.alerts[i].CreatedAt.After(m.alerts[j].CreatedAt) })
	// Stable, increasing ids in chronological order.
	for i := range m.alerts {
		id := int64(len(m.alerts) - i)
		m.alerts[i].ID = id
		for j := range m.alerts[i].Decisions {
			m.alerts[i].Decisions[j].AlertID = id
		}
	}
	m.nextAlert = int64(len(m.alerts) + 1)

	created := now.Add(-8 * 24 * time.Hour)
	m.allow = []Allowlist{{
		Name: "owner", Description: "Owner addresses, never banned",
		CreatedAt: created, UpdatedAt: created.Add(30 * time.Hour),
		Items: []AllowlistItem{
			{Value: "198.51.100.200", Description: "Home router", CreatedAt: created},
			{Value: "192.0.2.240/29", Description: "Office network", CreatedAt: created.Add(30 * time.Hour)},
		},
	}}
	return m
}

func (m *Mock) build(r *rand.Rand, created time.Time, att mockAttacker, sc mockScenario, now time.Time) Alert {
	host := mockHosts[r.IntN(len(mockHosts))]
	if sc.service == "appsec" && r.IntN(100) < 45 {
		host = mockHosts[0] // ardoise draws most WAF detections, as in real life
	}
	events := 1
	if sc.service != "appsec" {
		events = 3 + r.IntN(25)
	}
	a := Alert{
		CreatedAt:   created,
		StartAt:     created.Add(-time.Duration(events*(1+r.IntN(8))) * time.Second),
		StopAt:      created,
		Scenario:    sc.name,
		EventsCount: events,
		MachineID:   "crowdsec-host",
		Source: SourceInfo{
			IP: att.ip, Scope: "Ip", Value: att.ip, Country: att.country,
			ASName: att.asName, ASNumber: att.asNumber, Latitude: att.lat, Longitude: att.lon,
		},
		Decisions: []Decision{},
	}
	if sc.name != "local/waf-observation" {
		a.ScenarioVersion = fmt.Sprintf("0.%d", 1+r.IntN(9))
	}
	a.Message = fmt.Sprintf("Ip %s performed '%s' (%d events over %s) at %s", att.ip, sc.name, events, a.StopAt.Sub(a.StartAt).Round(time.Second), created.UTC().Format(time.RFC3339))

	ua := mockUAs[r.IntN(len(mockUAs))]
	for e := 0; e < min(events, 12); e++ {
		ts := a.StartAt.Add(time.Duration(e) * a.StopAt.Sub(a.StartAt) / time.Duration(max(events, 1)))
		meta := map[string]string{"source_ip": att.ip, "IsInEU": "false", "ASNOrg": att.asName, "SourceRange": ""}
		switch sc.service {
		case "ssh":
			meta["service"] = "ssh"
			meta["log_type"] = "ssh_failed-auth"
			meta["target_user"] = []string{"root", "admin", "ubuntu", "test", "oracle", "git"}[r.IntN(6)]
			a.Targets = appendTarget(a.Targets, Target{URI: "ssh · user " + meta["target_user"]})
		case "appsec":
			w := mockWAFRules[r.IntN(len(mockWAFRules))]
			if host == mockHosts[0] && r.IntN(100) < 40 {
				w = mockWAFRules[4] // the PUT autosave false positive candidate
			}
			meta["service"] = "appsec"
			meta["log_type"] = "appsec-info"
			meta["rule_name"] = w.rule
			meta["target_host"] = host
			meta["target_uri"] = w.uri
			meta["method"] = w.method
			meta["remediation"] = "allow (out-of-band)"
			a.Targets = appendTarget(a.Targets, Target{Host: host, URI: w.uri, Method: w.method, Rule: w.rule})
		default:
			uri := sc.uris[r.IntN(len(sc.uris))]
			status := []string{"404", "404", "403", "200", "301"}[r.IntN(5)]
			meta["service"] = "http"
			meta["log_type"] = "http_access-log"
			if r.IntN(2) == 0 {
				meta["target_fqdn"] = host
			} else {
				meta["traefik_router_name"] = strings.SplitN(host, ".", 2)[0] + "-https@docker"
			}
			meta["http_path"] = uri
			meta["http_verb"] = "GET"
			meta["http_status"] = status
			meta["http_user_agent"] = ua
			a.Targets = appendTarget(a.Targets, Target{Host: host, URI: uri, Method: "GET", Status: status})
		}
		a.Events = append(a.Events, Event{Timestamp: ts, Meta: meta})
	}

	if sc.ban {
		dur := 4 * time.Hour
		if r.IntN(100) < 10 {
			dur = 24 * time.Hour
		}
		remaining := dur - now.Sub(created)
		a.Decisions = append(a.Decisions, Decision{
			ID: m.nextDec, Origin: "crowdsec", Type: "ban", Scope: "Ip", Value: att.ip,
			Scenario: sc.name, Duration: remaining.Round(time.Second).String(), ExpiresAt: created.Add(dur),
			Country: att.country, ASName: att.asName,
		})
		m.nextDec++
	}
	classify(&a)
	metas := make([]map[string]string, 0, len(a.Events))
	for _, e := range a.Events {
		metas = append(metas, e.Meta)
	}
	enrich(&a, metas)
	return a
}

func appendTarget(ts []Target, t Target) []Target {
	for _, x := range ts {
		if x == t {
			return ts
		}
	}
	return append(ts, t)
}

func (m *Mock) Name() string                   { return "mock" }
func (m *Mock) Ping(ctx context.Context) error { return nil }

func refreshDuration(d *Decision, now time.Time) {
	if !d.ExpiresAt.IsZero() {
		d.Duration = d.ExpiresAt.Sub(now).Round(time.Second).String()
	}
}

func (m *Mock) Alerts(ctx context.Context, since time.Duration) ([]Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := []Alert{}
	for _, a := range m.alerts {
		if now.Sub(a.CreatedAt) > since {
			continue
		}
		c := a
		c.Events = nil
		c.Decisions = append([]Decision{}, a.Decisions...)
		for i := range c.Decisions {
			refreshDuration(&c.Decisions[i], now)
		}
		out = append(out, c)
	}
	return out, nil
}

func (m *Mock) Alert(ctx context.Context, id int64) (*Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.alerts {
		if a.ID == id {
			c := a
			c.Decisions = append([]Decision{}, a.Decisions...)
			for i := range c.Decisions {
				refreshDuration(&c.Decisions[i], time.Now())
			}
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Mock) ActiveDecisions(ctx context.Context) ([]Decision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := []Decision{}
	for _, a := range m.alerts {
		for _, d := range a.Decisions {
			if d.ExpiresAt.After(now) {
				refreshDuration(&d, now)
				out = append(out, d)
			}
		}
	}
	return out, nil
}

func (m *Mock) AddDecision(ctx context.Context, nd NewDecision) error {
	dur, err := ParseDuration(nd.Duration)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	reason := nd.Reason
	if reason == "" {
		reason = "manual '" + nd.Type + "' from rempart"
	}
	a := Alert{
		ID: m.nextAlert, CreatedAt: now, StartAt: now, StopAt: now, Scenario: reason,
		Message: "manual '" + nd.Type + "' from 'rempart'", EventsCount: 1, MachineID: "rempart",
		Source: SourceInfo{IP: nd.Value, Scope: nd.Scope, Value: nd.Value},
		Decisions: []Decision{{
			ID: m.nextDec, AlertID: m.nextAlert, Origin: "cscli", Type: nd.Type, Scope: nd.Scope, Value: nd.Value,
			Scenario: reason, Duration: dur.String(), ExpiresAt: now.Add(dur),
		}},
	}
	classify(&a)
	m.nextAlert++
	m.nextDec++
	m.alerts = append([]Alert{a}, m.alerts...)
	return nil
}

func (m *Mock) DeleteDecision(ctx context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.alerts {
		for j, d := range m.alerts[i].Decisions {
			if d.ID == id {
				m.alerts[i].Decisions = append(m.alerts[i].Decisions[:j:j], m.alerts[i].Decisions[j+1:]...)
				return nil
			}
		}
	}
	return ErrNotFound
}

func (m *Mock) Allowlists(ctx context.Context) ([]Allowlist, error) {
	return m.allow, nil
}
