// Package stats turns a list of alerts into the figures of the overview page.
package stats

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
)

type Count struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	Count int    `json:"count"`
}

type Bucket struct {
	T      time.Time `json:"t"`
	Bans   int       `json:"bans"`
	WAF    int       `json:"waf"`
	Others int       `json:"others"`
}

type Stats struct {
	Window          string           `json:"window"`
	GeneratedAt     time.Time        `json:"generatedAt"`
	Alerts          int              `json:"alerts"`
	AlertsPrev      int              `json:"alertsPrev"`
	Bans            int              `json:"bans"`
	WAF             int              `json:"waf"`
	WAFPrev         int              `json:"wafPrev"`
	Manual          int              `json:"manual"`
	UniqueIPs       int              `json:"uniqueIps"`
	UniqueIPsPrev   int              `json:"uniqueIpsPrev"`
	Countries       int              `json:"countries"`
	ActiveDecisions int              `json:"activeDecisions"`
	Recidivists     int              `json:"recidivists"`
	Timeline        []Bucket         `json:"timeline"`
	BucketSeconds   int              `json:"bucketSeconds"`
	TopScenarios    []Count          `json:"topScenarios"`
	TopCountries    []Count          `json:"topCountries"`
	TopAS           []Count          `json:"topAs"`
	TopIPs          []Count          `json:"topIps"`
	TopHosts        []Count          `json:"topHosts"`
	TopWAFRules     []Count          `json:"topWafRules"`
	Recent          []crowdsec.Alert `json:"recent"`
	Geo             []GeoPoint       `json:"geo"`
	Services        []Count          `json:"services"`
	Responses       Responses        `json:"responses"`
	TopPaths        []Count          `json:"topPaths"`
	ServedPaths     []Count          `json:"servedPaths"`
	Detection       Detection        `json:"detection"`
	Home            [2]float64       `json:"home"`
}

// GeoPoint groups nearby attackers (1° grid) for the map.
type GeoPoint struct {
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Count   int     `json:"count"`
	IPs     int     `json:"ips"`
	Country string  `json:"country,omitempty"`
	AS      string  `json:"as,omitempty"`
}

func top(m map[string]int, labels map[string]string, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Key: k, Label: labels[k], Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Compute summarises the alerts of the last win, all being the alerts of the last 2×win (the
// first half serves as the previous period for trends). Window, Home and ActiveDecisions are
// left to the caller.
func Compute(all []crowdsec.Alert, win time.Duration, now time.Time) Stats {
	bucket := time.Hour
	switch {
	case win <= time.Hour:
		bucket = 5 * time.Minute
	case win > 7*24*time.Hour:
		bucket = 24 * time.Hour
	case win > 24*time.Hour:
		bucket = 6 * time.Hour
	}
	// nb buckets, the last one being the current (partial) one.
	nb := int(win / bucket)
	first := now.Truncate(bucket).Add(-time.Duration(nb-1) * bucket)
	s := Stats{GeneratedAt: now, BucketSeconds: int(bucket.Seconds())}
	for i := range nb {
		s.Timeline = append(s.Timeline, Bucket{T: first.Add(time.Duration(i) * bucket)})
	}
	scen, ctry, as, ips, hosts, rules := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	asLabel := map[string]string{}
	prevIPs := map[string]bool{}
	type geoAcc struct {
		latSum, lonSum float64
		n              int
		ips            map[string]bool
		country, as    string
	}
	geo := map[[2]int]*geoAcc{}
	sites := newSiteNames(all)
	services, paths, served := map[string]int{}, map[string]int{}, map[string]int{}
	var detectSecs []float64
	var detectEvents []int
	ipLabel := map[string]string{}
	for _, al := range all {
		age := now.Sub(al.CreatedAt)
		if age > win {
			s.AlertsPrev++
			if al.Kind == crowdsec.KindWAF {
				s.WAFPrev++
			}
			if al.Kind != crowdsec.KindManual && al.Source.IP != "" {
				prevIPs[al.Source.IP] = true
			}
			continue
		}
		s.Alerts++
		switch al.Kind {
		case crowdsec.KindWAF:
			s.WAF++
		case crowdsec.KindManual:
			s.Manual++
		case crowdsec.KindBan:
			s.Bans++
		}
		idx := int(al.CreatedAt.Sub(s.Timeline[0].T) / bucket)
		if idx >= 0 && idx < len(s.Timeline) {
			switch al.Kind {
			case crowdsec.KindWAF:
				s.Timeline[idx].WAF++
			case crowdsec.KindBan:
				s.Timeline[idx].Bans++
			default:
				s.Timeline[idx].Others++
			}
		}
		if al.Kind == crowdsec.KindManual {
			continue
		}
		scen[al.Scenario]++
		services[al.Service]++
		for code, n := range al.Statuses {
			s.Responses.add(code, n)
		}
		if al.Kind == crowdsec.KindBan && al.EventsCount > 1 && !al.StartAt.IsZero() && al.StopAt.After(al.StartAt) {
			detectSecs = append(detectSecs, al.StopAt.Sub(al.StartAt).Seconds())
			detectEvents = append(detectEvents, al.EventsCount)
		}
		if al.Kind != crowdsec.KindWAF {
			seenPath, seenServed := map[string]bool{}, map[string]bool{}
			for _, t := range al.Targets {
				if !strings.HasPrefix(t.URI, "/") {
					continue
				}
				p := pathOnly(t.URI)
				if !seenPath[p] {
					seenPath[p] = true
					paths[p]++
				}
				if statusClass(t.Status) == "served" && !seenServed[p] {
					seenServed[p] = true
					served[p]++
				}
			}
		}
		if al.Source.Country != "" {
			ctry[al.Source.Country]++
		}
		if al.Source.ASNumber != "" {
			as[al.Source.ASNumber]++
			asLabel[al.Source.ASNumber] = al.Source.ASName
		}
		if al.Source.Latitude != 0 || al.Source.Longitude != 0 {
			k := [2]int{int(math.Floor(al.Source.Latitude)), int(math.Floor(al.Source.Longitude))}
			g := geo[k]
			if g == nil {
				g = &geoAcc{ips: map[string]bool{}, country: al.Source.Country, as: al.Source.ASName}
				geo[k] = g
			}
			g.latSum += al.Source.Latitude
			g.lonSum += al.Source.Longitude
			g.n++
			if al.Source.IP != "" {
				g.ips[al.Source.IP] = true
			}
		}
		if al.Source.IP != "" {
			ips[al.Source.IP]++
			ipLabel[al.Source.IP] = al.Source.Country
		}
		seenHost := map[string]bool{}
		for _, t := range al.Targets {
			if h := sites.canon(t.Host); h != "" && !seenHost[h] {
				seenHost[h] = true
				hosts[h]++
			}
			if al.Kind == crowdsec.KindWAF && t.Rule != "" {
				rules[t.Rule]++
			}
		}
		if len(s.Recent) < 12 {
			s.Recent = append(s.Recent, al)
		}
	}
	s.UniqueIPs = len(ips)
	s.UniqueIPsPrev = len(prevIPs)
	s.Countries = len(ctry)
	for _, c := range ips {
		if c > 1 {
			s.Recidivists++
		}
	}
	s.TopScenarios = top(scen, nil, 8)
	s.TopCountries = top(ctry, nil, 8)
	s.TopAS = top(as, asLabel, 8)
	s.TopIPs = top(ips, ipLabel, 8)
	s.TopHosts = top(hosts, nil, 8)
	s.TopWAFRules = top(rules, nil, 8)
	s.Services = top(services, nil, 8)
	s.TopPaths = top(paths, nil, 8)
	s.ServedPaths = top(served, nil, 8)
	s.Detection = detectionOf(detectSecs, detectEvents)
	s.Geo = make([]GeoPoint, 0, len(geo))
	for _, g := range geo {
		s.Geo = append(s.Geo, GeoPoint{
			Lat: math.Round(g.latSum/float64(g.n)*100) / 100, Lon: math.Round(g.lonSum/float64(g.n)*100) / 100,
			Count: g.n, IPs: len(g.ips), Country: g.country, AS: g.as,
		})
	}
	sort.Slice(s.Geo, func(i, j int) bool { return s.Geo[i].Count > s.Geo[j].Count })
	if len(s.Geo) > 150 {
		s.Geo = s.Geo[:150]
	}
	if s.Recent == nil {
		s.Recent = []crowdsec.Alert{}
	}
	return s
}
