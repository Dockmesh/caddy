package channel

import (
	"testing"
	"time"
)

func TestNewestVersions(t *testing.T) {
	list := []string{"v2.10.2", "v2.11.0-beta.1", "v2.11.8", "v2.11.10", "v2.11.9", "v2.12.0-beta.1", ""}
	tests := []struct {
		name               string
		list               []string
		track              string
		wantPatch, wantNew string
		wantMinor          string
	}{
		{"patches sort numerically", list, "2.11.x", "2.11.10", "2.11.10", ""},
		{"a new minor is reported", append(list, "v2.12.0"), "2.11.x", "2.11.10", "2.12.0", "2.12"},
		{"a new major is reported", append(list, "v3.0.1"), "2.11.x", "2.11.10", "3.0.1", "3.0"},
		{"pre-releases of the next minor are not", append(list, "v2.12.0-rc.1"), "2.11.x", "2.11.10", "2.11.10", ""},
		{"an older track sees the newer one", list, "2.10.x", "2.10.2", "2.11.10", "2.11"},
		{"2.1.x is not a prefix of 2.11.x", []string{"v2.1.5", "v2.11.9"}, "2.1.x", "2.1.5", "2.11.9", "2.11"},
		{"nothing published in the track", list, "2.13.x", "", "2.11.10", ""},
		{"empty list", nil, "2.11.x", "", "", ""},
	}
	for _, tt := range tests {
		patch, newest := NewestVersions(tt.list, tt.track)
		minor := NewMinor(tt.track, newest)
		if patch != tt.wantPatch || newest != tt.wantNew || minor != tt.wantMinor {
			t.Errorf("%s: got patch %q newest %q minor %q; want %q %q %q",
				tt.name, patch, newest, minor, tt.wantPatch, tt.wantNew, tt.wantMinor)
		}
	}
}

func TestNewStatusLastFailure(t *testing.T) {
	old := Run{ID: 1, Result: RunFailure, At: t0.Add(-48 * time.Hour)}
	newer := Run{ID: 2, Result: RunFailure, At: t0.Add(-2 * time.Hour)}
	ok := Run{ID: 3, Result: RunSuccess, At: t0.Add(-time.Hour)}
	tests := []struct {
		name   string
		this   Run
		recent []Run
		want   int64
	}{
		{"no failure", Run{ID: 9, Result: RunSuccess, At: t0}, []Run{ok}, 0},
		{"newest earlier failure, in any order", Run{ID: 9, Result: RunSuccess, At: t0}, []Run{newer, ok, old}, 2},
		{"this run failed", Run{ID: 9, Result: RunFailure, At: t0}, []Run{newer, old}, 9},
	}
	for _, tt := range tests {
		s := NewStatus(nil, tt.this, tt.recent, Upstream{}, t0)
		var got int64
		if s.LastFailure != nil {
			got = s.LastFailure.ID
		}
		if got != tt.want {
			t.Errorf("%s: last failure %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestNewStatusChannels(t *testing.T) {
	m := stableAt(t, false, "gate")
	s := NewStatus(m, Run{ID: 1, Result: RunSuccess, At: t0}, nil, Upstream{}, t0)
	if s.Manifest == nil || s.Manifest.Serial != m.Serial || !s.Manifest.ExpiresAt.Equal(m.ExpiresAt) {
		t.Fatalf("manifest info %+v, want serial %d expiry %s", s.Manifest, m.Serial, m.ExpiresAt)
	}
	tr := s.Channels[ImageDockmesh]["2.11.x"]
	if tr.Stable == nil || tr.Stable.Digest != dA || tr.Canary == nil || tr.Canary.Digest != dB {
		t.Fatalf("channels %+v, want stable %s canary %s", tr, dA, dB)
	}
	if s := NewStatus(nil, Run{}, nil, Upstream{}, t0); s.Manifest != nil {
		t.Errorf("status without a manifest has manifest info %+v", s.Manifest)
	}
}
