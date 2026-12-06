package stats

import (
	"sort"
	"strings"

	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
)

// statusClass sorts an HTTP status code: served (2xx), redirect (3xx), blocked (401/403/429), not found (404/410), error.
func statusClass(code string) string {
	switch {
	case code == "":
		return ""
	case code == "401" || code == "403" || code == "429":
		return "blocked"
	case code == "404" || code == "410":
		return "notFound"
	case strings.HasPrefix(code, "2"):
		return "served"
	case strings.HasPrefix(code, "3"):
		return "redirect"
	default:
		return "error"
	}
}

// pathOnly strips the query string, to group "/blog?page=1" and "/blog?page=2".
func pathOnly(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if len(uri) > 120 {
		uri = uri[:120] + "…"
	}
	return uri
}

// Responses counts the server's answers to the attackers' requests (HTTP events).
type Responses struct {
	Served   int `json:"served"`
	Redirect int `json:"redirect"`
	Blocked  int `json:"blocked"`
	NotFound int `json:"notFound"`
	Error    int `json:"error"`
}

func (r *Responses) add(code string, n int) {
	switch statusClass(code) {
	case "served":
		r.Served += n
	case "redirect":
		r.Redirect += n
	case "blocked":
		r.Blocked += n
	case "notFound":
		r.NotFound += n
	case "error":
		r.Error += n
	}
}

// Detection measures how long an attack lasted before being banned (first → last event of the scenario).
type Detection struct {
	Samples       int     `json:"samples"`
	MedianSeconds float64 `json:"medianSeconds"`
	P90Seconds    float64 `json:"p90Seconds"`
	MedianEvents  int     `json:"medianEvents"`
}

func detectionOf(secs []float64, events []int) Detection {
	d := Detection{Samples: len(secs)}
	if len(secs) == 0 {
		return d
	}
	sort.Float64s(secs)
	sort.Ints(events)
	d.MedianSeconds = secs[len(secs)/2]
	d.P90Seconds = secs[min(len(secs)-1, len(secs)*9/10)]
	d.MedianEvents = events[len(events)/2]
	return d
}

// siteNames maps Traefik router names ("blog", "docs") to the full host name seen elsewhere
// ("blog.example.org", "docs-site.example.org"), so that each site is counted once.
type siteNames map[string]string

func newSiteNames(alerts []crowdsec.Alert) siteNames {
	full := map[string]bool{}
	for _, a := range alerts {
		for _, t := range a.Targets {
			if strings.Contains(t.Host, ".") {
				full[t.Host] = true
			}
		}
	}
	byLabel := map[string][]string{}
	byPrefix := map[string][]string{}
	for h := range full {
		label := strings.SplitN(h, ".", 2)[0]
		byLabel[label] = append(byLabel[label], h)
		if i := strings.IndexByte(label, '-'); i > 0 {
			byPrefix[label[:i]] = append(byPrefix[label[:i]], h)
		}
	}
	m := siteNames{}
	for _, a := range alerts {
		for _, t := range a.Targets {
			h := t.Host
			if h == "" || strings.Contains(h, ".") || m[h] != "" {
				continue
			}
			if c := byLabel[h]; len(c) > 0 {
				sort.Strings(c)
				m[h] = shortest(c)
			} else if c := byPrefix[h]; len(c) == 1 {
				m[h] = c[0]
			}
		}
	}
	return m
}

func shortest(hs []string) string {
	best := hs[0]
	for _, h := range hs[1:] {
		if len(h) < len(best) {
			best = h
		}
	}
	return best
}

func (s siteNames) canon(h string) string {
	if c := s[h]; c != "" {
		return c
	}
	return h
}
