package stats

import (
	"testing"

	"github.com/thewhitewizard/rempart/server/internal/crowdsec"
)

func TestStatusClass(t *testing.T) {
	cases := map[string]string{"200": "served", "204": "served", "301": "redirect", "403": "blocked", "429": "blocked", "404": "notFound", "500": "error", "": ""}
	for in, want := range cases {
		if got := statusClass(in); got != want {
			t.Errorf("statusClass(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDetectionOf(t *testing.T) {
	d := detectionOf([]float64{30, 10, 20, 100, 40}, []int{5, 3, 4, 20, 6})
	if d.Samples != 5 || d.MedianSeconds != 30 || d.MedianEvents != 5 || d.P90Seconds != 100 {
		t.Errorf("detection = %+v", d)
	}
	if (detectionOf(nil, nil) != Detection{}) {
		t.Error("empty detection should be zero")
	}
}

func TestSiteNames(t *testing.T) {
	alerts := []crowdsec.Alert{
		{Targets: []crowdsec.Target{{Host: "status"}, {Host: "docs"}, {Host: "forum"}, {Host: "solo"}}},
		{Targets: []crowdsec.Target{{Host: "status.example.org"}, {Host: "docs-site.example.org"}, {Host: "forum.example.org"}, {Host: "www.forum.example.org"}}},
	}
	s := newSiteNames(alerts)
	for in, want := range map[string]string{"status": "status.example.org", "docs": "docs-site.example.org", "forum": "forum.example.org", "solo": "solo", "x.example.org": "x.example.org"} {
		if got := s.canon(in); got != want {
			t.Errorf("canon(%q) = %q, want %q", in, got, want)
		}
	}
}
