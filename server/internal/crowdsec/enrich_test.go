package crowdsec

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRouterName(t *testing.T) {
	cases := map[string]string{
		"status-https@docker":     "status",
		"shop-front-https@docker": "shop-front",
		"blog@file":               "blog",
		"-":                       "",
		"":                        "",
		"https@docker":            "https",
	}
	for in, want := range cases {
		if got := routerName(in); got != want {
			t.Errorf("routerName(%q) = %q, want %q", in, got, want)
		}
	}
}

// A real HTTP alert has no host name: the site comes from the Traefik router.
func TestRawAlertRouterServiceStatuses(t *testing.T) {
	raw := `{"id":7,"created_at":"2026-12-05T08:00:00Z","start_at":"2026-12-05T07:59:20Z","stop_at":"2026-12-05T08:00:00Z",
	"scenario":"crowdsecurity/http-sensitive-files","events_count":3,
	"decisions":[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.1","duration":"3h59m"}],
	"source":{"ip":"192.0.2.1","scope":"Ip","value":"192.0.2.1"},
	"events":[
	 {"timestamp":"2026-12-05T07:59:20Z","meta":[{"key":"service","value":"http"},{"key":"traefik_router_name","value":"status-https@docker"},{"key":"http_path","value":"/.env?x=1"},{"key":"http_status","value":"200"}]},
	 {"timestamp":"2026-12-05T07:59:40Z","meta":[{"key":"service","value":"http"},{"key":"traefik_router_name","value":"status-https@docker"},{"key":"http_path","value":"/.git/config"},{"key":"http_status","value":"404"}]},
	 {"timestamp":"2026-12-05T08:00:00Z","meta":[{"key":"service","value":"http"},{"key":"traefik_router_name","value":"status-https@docker"},{"key":"http_path","value":"/.git/config"},{"key":"http_status","value":"404"}]}
	]}`
	var r rawAlert
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	a := r.toAlert(false)
	if a.Service != ServiceHTTP {
		t.Errorf("service = %q", a.Service)
	}
	if len(a.Targets) == 0 || a.Targets[0].Host != "status" {
		t.Fatalf("targets = %+v", a.Targets)
	}
	if a.Statuses["404"] != 2 || a.Statuses["200"] != 1 {
		t.Errorf("statuses = %v", a.Statuses)
	}
	if got := a.StopAt.Sub(a.StartAt); got != 40*time.Second {
		t.Errorf("duration = %v", got)
	}
}
