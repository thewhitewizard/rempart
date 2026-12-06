// Package jsonhttp writes the JSON responses shared by the API and the authentication handlers.
package jsonhttp

import (
	"encoding/json"
	"net"
	"net/http"
)

// Write sends v as JSON, never cached.
func Write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Error sends {"error": msg}; msg is shown as is in the interface.
func Error(w http.ResponseWriter, status int, msg string) {
	Write(w, status, map[string]string{"error": msg})
}

// ClientIP is the address of the peer. Rempart trusts no forwarding header: behind a
// reverse proxy, every client shares the proxy's address for login throttling.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
