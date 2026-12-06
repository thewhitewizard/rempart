package httpapi

import (
	"io/fs"
	"log/slog"
	"net/http"

	"github.com/thewhitewizard/rempart/server/internal/auth"
	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
	"github.com/thewhitewizard/rempart/server/internal/jsonhttp"
)

// Config gathers what the HTTP layer needs.
type Config struct {
	Source crowdsec.Source
	Auth   *auth.Auth
	Log    *slog.Logger
	Home   [2]float64 // lat, lon of the server on the attack map
	UI     fs.FS      // built interface (index.html, assets/)
}

// New returns the complete handler: API, interface and security middleware.
func New(c Config) http.Handler {
	api := newAPI(c.Source, c.Log, c.Home)
	a := c.Auth

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", a.HandleLogin)
	mux.HandleFunc("POST /api/auth/logout", a.HandleLogout)
	mux.HandleFunc("GET /api/auth/me", a.HandleMe)
	mux.HandleFunc("GET /api/health", a.Require(api.handleHealth))
	mux.HandleFunc("GET /api/stats", a.Require(api.handleStats))
	mux.HandleFunc("GET /api/alerts", a.Require(api.handleAlerts))
	mux.HandleFunc("GET /api/alerts/{id}", a.Require(api.handleAlert))
	mux.HandleFunc("GET /api/decisions", a.Require(api.handleDecisions))
	mux.HandleFunc("POST /api/decisions", a.Require(api.handleAddDecision))
	mux.HandleFunc("DELETE /api/decisions/{id}", a.Require(api.handleDeleteDecision))
	mux.HandleFunc("GET /api/allowlists", a.Require(api.handleAllowlists))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		jsonhttp.Error(w, http.StatusNotFound, "Not found")
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.Handle("/", spa(c.UI))

	return securityHeaders(csrf(mux))
}
