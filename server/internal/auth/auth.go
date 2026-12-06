// Package auth handles the administrator login (bcrypt password + TOTP), sessions and lockout.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/thewhitewizard/rempart/server/internal/jsonhttp"
	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "rempart_session"
	sessionTTL    = 12 * time.Hour
	idleTTL       = 2 * time.Hour
	MaxFailures   = 5 // failed logins per IP within failureWindow before lockout
	failureWindow = 15 * time.Minute
)

type session struct {
	user     string
	created  time.Time
	lastSeen time.Time
}

type Auth struct {
	user         string
	passwordHash []byte
	totpSecret   string
	secureCookie bool

	mu       sync.Mutex
	sessions map[string]*session
	failures map[string][]time.Time
	usedTOTP map[string]time.Time // code replay protection
	dummy    []byte
}

// New creates the authenticator; call Run to purge expired sessions in the background.
func New(user string, hash []byte, totpSecret string, secure bool) *Auth {
	dummy, _ := bcrypt.GenerateFromPassword([]byte("timing-equaliser"), bcrypt.DefaultCost)
	a := &Auth{
		user: user, passwordHash: hash, totpSecret: totpSecret, secureCookie: secure,
		sessions: map[string]*session{}, failures: map[string][]time.Time{}, usedTOTP: map[string]time.Time{},
		dummy: dummy,
	}
	return a
}

// Run purges expired sessions and old login failures until ctx is cancelled.
func (a *Auth) Run(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		a.mu.Lock()
		now := time.Now()
		for k, s := range a.sessions {
			if now.Sub(s.created) > sessionTTL || now.Sub(s.lastSeen) > idleTTL {
				delete(a.sessions, k)
			}
		}
		for k, t := range a.usedTOTP {
			if now.Sub(t) > 2*time.Minute {
				delete(a.usedTOTP, k)
			}
		}
		for ip, fs := range a.failures {
			if len(fs) == 0 || now.Sub(fs[len(fs)-1]) > failureWindow {
				delete(a.failures, ip)
			}
		}
		a.mu.Unlock()
	}
}

func (a *Auth) locked(ip string) (bool, time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	var recent []time.Time
	for _, t := range a.failures[ip] {
		if now.Sub(t) < failureWindow {
			recent = append(recent, t)
		}
	}
	a.failures[ip] = recent
	if len(recent) >= MaxFailures {
		return true, failureWindow - now.Sub(recent[0])
	}
	return false, 0
}

func (a *Auth) fail(ip string) {
	a.mu.Lock()
	a.failures[ip] = append(a.failures[ip], time.Now())
	a.mu.Unlock()
}

func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *Auth) HandleLogin(w http.ResponseWriter, r *http.Request) {
	ip := jsonhttp.ClientIP(r)
	if lk, wait := a.locked(ip); lk {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		jsonhttp.Error(w, http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	var in struct {
		User     string `json:"user"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		jsonhttp.Error(w, http.StatusBadRequest, "Invalid request")
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(in.User), []byte(a.user)) == 1
	hash := a.passwordHash
	if !userOK {
		hash = a.dummy
	}
	passOK := bcrypt.CompareHashAndPassword(hash, []byte(in.Password)) == nil
	if !userOK || !passOK {
		a.fail(ip)
		time.Sleep(300 * time.Millisecond)
		jsonhttp.Error(w, http.StatusUnauthorized, "Incorrect credentials")
		return
	}
	if a.totpSecret != "" {
		if in.Code == "" {
			jsonhttp.Write(w, http.StatusUnauthorized, map[string]any{"error": "Two-factor authentication code required", "totpRequired": true})
			return
		}
		a.mu.Lock()
		_, replay := a.usedTOTP[in.Code]
		a.mu.Unlock()
		if replay || !totp.Validate(in.Code, a.totpSecret) {
			a.fail(ip)
			jsonhttp.Write(w, http.StatusUnauthorized, map[string]any{"error": "Incorrect two-factor authentication code", "totpRequired": true})
			return
		}
		a.mu.Lock()
		a.usedTOTP[in.Code] = time.Now()
		a.mu.Unlock()
	}
	token := newToken()
	now := time.Now()
	a.mu.Lock()
	delete(a.failures, ip)
	a.sessions[token] = &session{user: a.user, created: now, lastSeen: now}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: a.secureCookie,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds()),
	})
	jsonhttp.Write(w, http.StatusOK, map[string]any{"user": a.user, "totp": a.totpSecret != ""})
}

func (a *Auth) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: a.secureCookie, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) current(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return "", false
	}
	now := time.Now()
	if now.Sub(s.created) > sessionTTL || now.Sub(s.lastSeen) > idleTTL {
		delete(a.sessions, c.Value)
		return "", false
	}
	s.lastSeen = now
	return s.user, true
}

func (a *Auth) HandleMe(w http.ResponseWriter, r *http.Request) {
	user, ok := a.current(r)
	if !ok {
		jsonhttp.Error(w, http.StatusUnauthorized, "Not logged in")
		return
	}
	jsonhttp.Write(w, http.StatusOK, map[string]any{"user": user, "totp": a.totpSecret != ""})
}

// Require protects API routes with a valid session. CSRF is handled globally (see csrf in main.go).
func (a *Auth) Require(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.current(r); !ok {
			jsonhttp.Error(w, http.StatusUnauthorized, "Not logged in")
			return
		}
		next(w, r)
	}
}
