package scoring

import (
	"testing"

	"scoutline/internal/types"
)

func TestRankOrder(t *testing.T) {
	fs := []types.Finding{
		{ID: "plain-critical", CVSS: 9.8},
		{ID: "likely-medium", CVSS: 5.0, EPSS: 0.2},
		{ID: "kev-low", CVSS: 3.1, KEV: true},
		{ID: "kev-high", CVSS: 8.1, KEV: true},
		{ID: "info", Severity: types.SevInfo},
	}
	Rank(fs)
	want := []string{"kev-high", "kev-low", "likely-medium", "plain-critical", "info"}
	for i, w := range want {
		if fs[i].ID != w {
			t.Fatalf("position %d: got %s, want %s (all: %+v)", i, fs[i].ID, w, fs)
		}
	}
}

func TestVersionOnlyRanksLower(t *testing.T) {
	a := Score(types.Finding{CVSS: 9.8, Confidence: types.ConfidenceVersion})
	b := Score(types.Finding{CVSS: 9.8, Confidence: types.ConfidenceVersionOnly})
	if b >= a {
		t.Fatalf("version_only %.1f not below version %.1f", b, a)
	}
	if s := Score(types.Finding{CVSS: 10, KEV: true}); s != 100 {
		t.Fatalf("max score %.1f, want 100", s)
	}
}
