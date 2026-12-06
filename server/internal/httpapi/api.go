// Package httpapi serves the JSON API, the security middleware and the embedded interface.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
	"github.com/thewhitewizard/rempart/server/internal/jsonhttp"
	"github.com/thewhitewizard/rempart/server/internal/stats"
)

type API struct {
	src  crowdsec.Source
	log  *slog.Logger
	home [2]float64

	mu    sync.Mutex
	cache map[time.Duration]cachedAlerts
}

type cachedAlerts struct {
	at     time.Time
	alerts []crowdsec.Alert
}

const cacheTTL = 20 * time.Second

func newAPI(src crowdsec.Source, log *slog.Logger, home [2]float64) *API {
	return &API{src: src, log: log, home: home, cache: map[time.Duration]cachedAlerts{}}
}

func (a *API) alerts(ctx context.Context, since time.Duration) ([]crowdsec.Alert, error) {
	a.mu.Lock()
	c, ok := a.cache[since]
	a.mu.Unlock()
	if ok && time.Since(c.at) < cacheTTL {
		return c.alerts, nil
	}
	alerts, err := a.src.Alerts(ctx, since)
	if err != nil {
		return nil, err
	}
	sort.Slice(alerts, func(i, j int) bool { return alerts[i].CreatedAt.After(alerts[j].CreatedAt) })
	a.mu.Lock()
	a.cache[since] = cachedAlerts{time.Now(), alerts}
	a.mu.Unlock()
	return alerts, nil
}

func (a *API) invalidate() {
	a.mu.Lock()
	a.cache = map[time.Duration]cachedAlerts{}
	a.mu.Unlock()
}

func (a *API) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, crowdsec.ErrNotFound) {
		jsonhttp.Error(w, http.StatusNotFound, "Not found")
		return
	}
	a.log.Error("source error", "err", err)
	jsonhttp.Error(w, http.StatusBadGateway, "CrowdSec is not responding correctly: "+err.Error())
}

func windowParam(r *http.Request, def time.Duration) time.Duration {
	switch r.URL.Query().Get("window") {
	case "1h":
		return time.Hour
	case "24h":
		return 24 * time.Hour
	case "7d":
		return 7 * 24 * time.Hour
	case "30d":
		return 30 * 24 * time.Hour
	}
	return def
}

// --- handlers ---

func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	status := map[string]any{"source": a.src.Name(), "lapi": "ok", "time": time.Now()}
	if err := a.src.Ping(ctx); err != nil {
		status["lapi"] = "error"
		status["error"] = err.Error()
	}
	jsonhttp.Write(w, http.StatusOK, status)
}

func (a *API) handleAlerts(w http.ResponseWriter, r *http.Request) {
	alerts, err := a.alerts(r.Context(), windowParam(r, 7*24*time.Hour))
	if err != nil {
		a.fail(w, err)
		return
	}
	jsonhttp.Write(w, http.StatusOK, alerts)
}

func (a *API) handleAlert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid ID")
		return
	}
	alert, err := a.src.Alert(r.Context(), id)
	if err != nil {
		a.fail(w, err)
		return
	}
	jsonhttp.Write(w, http.StatusOK, alert)
}

func (a *API) handleDecisions(w http.ResponseWriter, r *http.Request) {
	ds, err := a.src.ActiveDecisions(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].ExpiresAt.After(ds[j].ExpiresAt) })
	jsonhttp.Write(w, http.StatusOK, ds)
}

var reasonRe = regexp.MustCompile(`^[\p{L}\p{N} _.,:;'’()/@#+-]{0,120}$`)

func (a *API) handleAddDecision(w http.ResponseWriter, r *http.Request) {
	var in crowdsec.NewDecision
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid request")
		return
	}
	in.Value = strings.TrimSpace(in.Value)
	if ip := net.ParseIP(in.Value); ip != nil {
		in.Scope, in.Value = "Ip", ip.String()
	} else if _, n, err := net.ParseCIDR(in.Value); err == nil {
		ones, bits := n.Mask.Size()
		if (bits == 32 && ones < 16) || (bits == 128 && ones < 32) {
			jsonhttp.Error(w, http.StatusBadRequest, "Range too wide: /16 at least in IPv4, /32 in IPv6")
			return
		}
		in.Scope, in.Value = "Range", n.String()
	} else {
		jsonhttp.Error(w, http.StatusBadRequest, "Adresse IP ou plage CIDR invalide")
		return
	}
	if in.Type == "" {
		in.Type = "ban"
	}
	if in.Type != "ban" && in.Type != "captcha" {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid decision type")
		return
	}
	dur, err := crowdsec.ParseDuration(in.Duration)
	if err != nil || dur < time.Minute || dur > 365*24*time.Hour {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid duration (1m to 365d)")
		return
	}
	in.Duration = dur.String()
	in.Reason = strings.TrimSpace(in.Reason)
	if !reasonRe.MatchString(in.Reason) {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid reason (120 characters, no special characters)")
		return
	}
	if err := a.src.AddDecision(r.Context(), in); err != nil {
		a.fail(w, err)
		return
	}
	a.invalidate()
	a.log.Info("decision added", "value", in.Value, "type", in.Type, "duration", in.Duration, "by", jsonhttp.ClientIP(r))
	jsonhttp.Write(w, http.StatusCreated, map[string]string{"status": "ok"})
}

func (a *API) handleDeleteDecision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid ID")
		return
	}
	if err := a.src.DeleteDecision(r.Context(), id); err != nil {
		a.fail(w, err)
		return
	}
	a.invalidate()
	a.log.Info("decision deleted", "id", id, "by", jsonhttp.ClientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAllowlists(w http.ResponseWriter, r *http.Request) {
	al, err := a.src.Allowlists(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	jsonhttp.Write(w, http.StatusOK, al)
}

func (a *API) handleStats(w http.ResponseWriter, r *http.Request) {
	win := windowParam(r, 24*time.Hour)
	// Twice the window, to compare with the previous period.
	all, err := a.alerts(r.Context(), 2*win)
	if err != nil {
		a.fail(w, err)
		return
	}
	s := stats.Compute(all, win, time.Now())
	s.Window = r.URL.Query().Get("window")
	s.Home = a.home
	if ds, err := a.src.ActiveDecisions(r.Context()); err == nil {
		s.ActiveDecisions = len(ds)
	}
	jsonhttp.Write(w, http.StatusOK, s)
}
