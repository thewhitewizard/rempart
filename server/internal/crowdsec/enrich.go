package crowdsec

import "strings"

// Targeted services, as CrowdSec names them in the "service" meta of events.
const (
	ServiceHTTP   = "http"
	ServiceAppSec = "appsec"
	ServiceSSH    = "ssh"
	ServiceOther  = "other"
)

// enrich completes an alert from the metas of its events: targeted service and HTTP status codes returned.
// Call it after classify (the kind is the fallback for the service).
func enrich(a *Alert, metas []map[string]string) {
	a.Service = serviceOf(a, metas)
	for _, m := range metas {
		if code := first(m, statusKeys); code != "" && code != "-" {
			if a.Statuses == nil {
				a.Statuses = map[string]int{}
			}
			a.Statuses[code]++
		}
	}
}

func serviceOf(a *Alert, metas []map[string]string) string {
	for _, m := range metas {
		switch s := strings.ToLower(m["service"]); s {
		case ServiceHTTP, ServiceAppSec, ServiceSSH:
			return s
		}
	}
	switch {
	case a.Kind == KindWAF:
		return ServiceAppSec
	case strings.Contains(a.Scenario, "ssh"):
		return ServiceSSH
	case strings.Contains(a.Scenario, "http"):
		return ServiceHTTP
	}
	return ServiceOther
}

// hostOf gives the targeted site: the host name when known, otherwise the Traefik router
// ("blog-https@docker" becomes "blog"), the only clue in access logs.
func hostOf(m map[string]string) string {
	if h := first(m, hostKeys); h != "" && h != "-" {
		return h
	}
	return routerName(m["traefik_router_name"])
}

func routerName(v string) string {
	if v == "" || v == "-" {
		return ""
	}
	if i := strings.IndexByte(v, '@'); i >= 0 {
		v = v[:i]
	}
	for _, suf := range []string{"-websecure", "-secure", "-https", "-http", "-web"} {
		if strings.HasSuffix(v, suf) && len(v) > len(suf) {
			return strings.TrimSuffix(v, suf)
		}
	}
	return v
}
