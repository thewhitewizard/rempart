// Package crowdsec reads alerts and manages decisions through the CrowdSec Local API,
// or through a generator of demo data.
package crowdsec

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Source is where the data comes from: the real CrowdSec LAPI or the mock generator.
type Source interface {
	// Alerts returns alerts created after since, most recent first.
	Alerts(ctx context.Context, since time.Duration) ([]Alert, error)
	Alert(ctx context.Context, id int64) (*Alert, error)
	// ActiveDecisions returns local decisions still in force (community blocklist excluded).
	ActiveDecisions(ctx context.Context) ([]Decision, error)
	AddDecision(ctx context.Context, d NewDecision) error
	DeleteDecision(ctx context.Context, id int64) error
	Allowlists(ctx context.Context) ([]Allowlist, error)
	Ping(ctx context.Context) error
	Name() string
}

var ErrNotFound = errors.New("not found")

type SourceInfo struct {
	IP        string  `json:"ip"`
	Range     string  `json:"range,omitempty"`
	Scope     string  `json:"scope"`
	Value     string  `json:"value"`
	Country   string  `json:"country,omitempty"`
	ASName    string  `json:"asName,omitempty"`
	ASNumber  string  `json:"asNumber,omitempty"`
	Latitude  float64 `json:"latitude,omitempty"`
	Longitude float64 `json:"longitude,omitempty"`
}

type Target struct {
	Host   string `json:"host,omitempty"`
	URI    string `json:"uri,omitempty"`
	Method string `json:"method,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Status string `json:"status,omitempty"`
}

type Event struct {
	Timestamp time.Time         `json:"timestamp"`
	Meta      map[string]string `json:"meta"`
}

// Alert kinds, derived from scenario and decisions.
const (
	KindBan    = "ban"    // detection that led to a decision
	KindWAF    = "waf"    // AppSec detection (observation or blocking)
	KindManual = "manual" // decision added by hand (cscli / this UI)
	KindInfo   = "info"   // detection without decision
)

type Alert struct {
	ID              int64          `json:"id"`
	Kind            string         `json:"kind"`
	CreatedAt       time.Time      `json:"createdAt"`
	StartAt         time.Time      `json:"startAt"`
	StopAt          time.Time      `json:"stopAt"`
	Scenario        string         `json:"scenario"`
	ScenarioVersion string         `json:"scenarioVersion,omitempty"`
	Message         string         `json:"message"`
	EventsCount     int            `json:"eventsCount"`
	Simulated       bool           `json:"simulated"`
	MachineID       string         `json:"machineId,omitempty"`
	Source          SourceInfo     `json:"source"`
	Targets         []Target       `json:"targets,omitempty"`
	Service         string         `json:"service,omitempty"`
	Statuses        map[string]int `json:"statuses,omitempty"` // HTTP status code → number of events
	Decisions       []Decision     `json:"decisions"`
	Events          []Event        `json:"events,omitempty"` // detail only
}

type Decision struct {
	ID        int64     `json:"id"`
	AlertID   int64     `json:"alertId,omitempty"`
	Origin    string    `json:"origin"`
	Type      string    `json:"type"`
	Scope     string    `json:"scope"`
	Value     string    `json:"value"`
	Scenario  string    `json:"scenario"`
	Duration  string    `json:"duration"`
	ExpiresAt time.Time `json:"expiresAt"`
	Simulated bool      `json:"simulated"`
	Country   string    `json:"country,omitempty"`
	ASName    string    `json:"asName,omitempty"`
}

type NewDecision struct {
	Value    string `json:"value"`
	Scope    string `json:"scope"` // Ip or Range
	Type     string `json:"type"`  // ban or captcha
	Duration string `json:"duration"`
	Reason   string `json:"reason"`
}

type AllowlistItem struct {
	Value       string     `json:"value"`
	Description string     `json:"description,omitempty"`
	Expiration  *time.Time `json:"expiration,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

type Allowlist struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	CreatedAt   time.Time       `json:"createdAt"`
	UpdatedAt   time.Time       `json:"updatedAt"`
	Items       []AllowlistItem `json:"items"`
}

// classify derives the alert kind from its scenario and decisions.
func classify(a *Alert) {
	switch {
	case isWAFScenario(a.Scenario):
		a.Kind = KindWAF
	case len(a.Decisions) > 0 && (a.Decisions[0].Origin == "cscli" || a.Decisions[0].Origin == "rempart" || a.Decisions[0].Origin == "console"):
		a.Kind = KindManual
	case len(a.Decisions) > 0:
		a.Kind = KindBan
	default:
		a.Kind = KindInfo
	}
}

func isWAFScenario(s string) bool {
	return s == "local/waf-observation" || hasAny(s, "appsec", "vpatch")
}

func hasAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ParseDuration accepts Go durations plus a "d" (days) suffix, like cscli.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, err
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}
