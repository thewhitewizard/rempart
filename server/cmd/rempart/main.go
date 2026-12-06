// Command rempart is a self-hosted web console for CrowdSec.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"

	"github.com/thewhitewizard/rempart/server/internal/auth"
	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
	"github.com/thewhitewizard/rempart/server/internal/httpapi"
	"github.com/thewhitewizard/rempart/server/ui"
)

// version is set at build time: -ldflags "-X main.version=...".
var version = "dev"

// env reads NAME, or the content of the file named by NAME_FILE (Docker secrets).
func env(name, def string) string {
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read %s_FILE: %v\n", name, err)
			os.Exit(1)
		}
		return strings.TrimSpace(string(b))
	}
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "hash-password":
			hashPassword()
			return
		case "totp-setup":
			totpSetup()
			return
		case "version":
			fmt.Println(version)
			return
		case "healthcheck": // for Docker HEALTHCHECK in a shell-less image
			addr := env("REMPART_LISTEN", "127.0.0.1:3000")
			if strings.HasPrefix(addr, "0.0.0.0:") || strings.HasPrefix(addr, ":") {
				addr = "127.0.0.1:" + addr[strings.LastIndex(addr, ":")+1:]
			}
			c := http.Client{Timeout: 3 * time.Second}
			resp, err := c.Get("http://" + addr + "/healthz")
			if err != nil || resp.StatusCode != http.StatusOK {
				os.Exit(1)
			}
			return
		case "-h", "--help", "help":
			usage()
			return
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "rempart:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`Rempart - web console for CrowdSec

Usage:
  rempart                 start the server (configured by environment variables)
  rempart hash-password   print the bcrypt hash of the administrator password
  rempart totp-setup      generate a two-factor authentication (TOTP) secret
  rempart version

Variables (each also accepts NAME_FILE, for Docker secrets):
  REMPART_LISTEN               listen address (default 127.0.0.1:3000)
  REMPART_MOCK                 1 = demo data, no CrowdSec needed
  CROWDSEC_LAPI_URL            ex. http://crowdsec:8080
  CROWDSEC_MACHINE_ID          identifiant machine (cscli machines add rempart --auto -f -)
  CROWDSEC_MACHINE_PASSWORD    machine password
  REMPART_ADMIN_USER           default admin
  REMPART_ADMIN_PASSWORD_HASH  hash bcrypt (rempart hash-password)
  REMPART_TOTP_SECRET          TOTP secret (rempart totp-setup), strongly recommended
  REMPART_COOKIE_SECURE        1 when served over HTTPS
`)
}

func hashPassword() {
	fmt.Fprint(os.Stderr, "Password: ")
	var pw []byte
	var err error
	if term.IsTerminal(int(os.Stdin.Fd())) {
		pw, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		line, e := bufio.NewReader(os.Stdin).ReadString('\n')
		pw, err = []byte(strings.TrimRight(line, "\r\n")), e
		if errors.Is(err, os.ErrClosed) || (err != nil && len(pw) > 0) {
			err = nil
		}
	}
	if err != nil && len(pw) == 0 {
		fmt.Fprintln(os.Stderr, "lecture impossible:", err)
		os.Exit(1)
	}
	if len(pw) < 12 {
		fmt.Fprintln(os.Stderr, "12 characters minimum")
		os.Exit(1)
	}
	h, err := bcrypt.GenerateFromPassword(pw, 12)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(string(h))
}

func totpSetup() {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Rempart", AccountName: env("REMPART_ADMIN_USER", "admin")})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Secret (REMPART_TOTP_SECRET) :", key.Secret())
	fmt.Println("URL to add to your authenticator app:")
	fmt.Println(key.URL())
}

func run() error {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	listen := env("REMPART_LISTEN", "127.0.0.1:3000")
	mock := env("REMPART_MOCK", "") == "1"

	var src crowdsec.Source
	if mock {
		src = crowdsec.NewMock()
		log.Warn("demo data mode (REMPART_MOCK=1)")
	} else {
		lapiURL := env("CROWDSEC_LAPI_URL", "")
		id := env("CROWDSEC_MACHINE_ID", "")
		pw := env("CROWDSEC_MACHINE_PASSWORD", "")
		if lapiURL == "" || id == "" || pw == "" {
			return errors.New("CROWDSEC_LAPI_URL, CROWDSEC_MACHINE_ID and CROWDSEC_MACHINE_PASSWORD are required (or REMPART_MOCK=1)")
		}
		src = crowdsec.NewLAPI(lapiURL, id, pw, version)
	}

	user := env("REMPART_ADMIN_USER", "admin")
	hash := env("REMPART_ADMIN_PASSWORD_HASH", "")
	if hash == "" {
		if !mock {
			return errors.New("REMPART_ADMIN_PASSWORD_HASH is required (rempart hash-password)")
		}
		h, _ := bcrypt.GenerateFromPassword([]byte("rempart-demo"), bcrypt.MinCost)
		hash = string(h)
		log.Warn("demo account: admin / rempart-demo")
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		return fmt.Errorf("REMPART_ADMIN_PASSWORD_HASH is not a bcrypt hash: %w", err)
	}
	totpSecret := env("REMPART_TOTP_SECRET", "")
	if totpSecret == "" && !mock {
		log.Warn("two-factor authentication disabled: setting REMPART_TOTP_SECRET is strongly recommended")
	}
	authn := auth.New(user, []byte(hash), totpSecret, env("REMPART_COOKIE_SECURE", "") == "1")
	home, err := homeLocation(env("REMPART_HOME", ""))
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr: listen,
		Handler: httpapi.New(httpapi.Config{
			Source: src,
			Auth:   authn,
			Log:    log,
			Home:   home,
			UI:     ui.Dist(),
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	// SIGTERM (docker stop) or Ctrl-C: stop accepting connections, let the requests in
	// flight finish (10 s at most, docker waits 10 s before SIGKILL), then return.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go authn.Run(ctx)

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("rempart started", "listen", listen, "source", src.Name(), "version", version)

	select {
	case err := <-errc: // could not listen
		return err
	case <-ctx.Done():
	}
	stop() // a second signal kills the process right away
	log.Info("shutdown requested")
	sctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Info("rempart stopped")
	return nil
}

// homeLocation parses REMPART_HOME ("lat,lon"), the server's position on the attack map. Default: Paris.
func homeLocation(v string) ([2]float64, error) {
	if v == "" {
		return [2]float64{48.86, 2.35}, nil
	}
	parts := strings.Split(v, ",")
	if len(parts) == 2 {
		lat, e1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
		lon, e2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		if e1 == nil && e2 == nil && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
			return [2]float64{lat, lon}, nil
		}
	}
	return [2]float64{}, fmt.Errorf("invalid REMPART_HOME (%q): expected \"lat,lon\", for example 48.86,2.35", v)
}
