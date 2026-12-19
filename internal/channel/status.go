package channel

import (
	"strings"
	"time"
)

// Status is the pipeline's own health record, published next to the
// manifest as status.json. It is not signed and servers never read it;
// monitoring reads it to warn about failed runs, an expiring manifest or
// a new Caddy minor that needs a track change in Dockmesh.
type Status struct {
	SchemaVersion int       `json:"schema_version"`
	UpdatedAt     time.Time `json:"updated_at"`
	LastRun       Run       `json:"last_run"`
	// LastFailure is the newest failed release run among the recent ones,
	// this run included; null when none failed.
	LastFailure *Run                             `json:"last_failure"`
	Manifest    *ManifestInfo                    `json:"manifest"`
	Channels    map[string]map[string]TrackState `json:"channels"`
	Upstream    Upstream                         `json:"upstream"`
}

type Run struct {
	ID      int64     `json:"id"`
	URL     string    `json:"url"`
	Trigger string    `json:"trigger"`
	Result  string    `json:"result"`
	At      time.Time `json:"at"`
}

type ManifestInfo struct {
	Serial    int64     `json:"serial"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type TrackState struct {
	Canary *Ref `json:"canary"`
	Stable *Ref `json:"stable"`
}

// Upstream is what Caddy has released. NewMinor is set when a release
// exists beyond Track; the pipeline never moves to it by itself.
type Upstream struct {
	Track       string    `json:"track"`
	NewestPatch string    `json:"newest_patch"`
	Newest      string    `json:"newest"`
	NewMinor    string    `json:"new_minor"`
	CheckedAt   time.Time `json:"checked_at,omitzero"`
}

// Run results as published in status.json.
const (
	RunSuccess = "success"
	RunFailure = "failure"
)

// FailedConclusion reports whether a GitHub run conclusion counts as a
// failed release run. A cancelled run was replaced by a newer one.
func FailedConclusion(c string) bool {
	switch c {
	case "failure", "timed_out", "startup_failure":
		return true
	}
	return false
}

// NewestVersions returns the newest patch release in track and the newest
// release overall from a Go module version list ("v2.11.9" per line).
// Pre-releases are ignored.
func NewestVersions(list []string, track string) (patch, newest string) {
	prefix := strings.TrimSuffix(track, "x")
	for _, v := range list {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		if !versionRe.MatchString(v) {
			continue
		}
		if newest == "" || compareDotted(v, newest) > 0 {
			newest = v
		}
		if strings.HasPrefix(v, prefix) && (patch == "" || compareDotted(v, patch) > 0) {
			patch = v
		}
	}
	return patch, newest
}

// NewMinor returns the MAJOR.MINOR of newest when it is past track, else "".
func NewMinor(track, newest string) string {
	if newest == "" {
		return ""
	}
	t, err := TrackOf(newest)
	if err != nil || compareDotted(strings.TrimSuffix(t, ".x"), strings.TrimSuffix(track, ".x")) <= 0 {
		return ""
	}
	return strings.TrimSuffix(t, ".x")
}

// NewStatus assembles the status of this run. m may be nil when no
// manifest was published yet; recent are earlier completed runs.
func NewStatus(m *Manifest, this Run, recent []Run, up Upstream, now time.Time) *Status {
	s := &Status{
		SchemaVersion: 1,
		UpdatedAt:     now,
		LastRun:       this,
		Channels:      map[string]map[string]TrackState{},
		Upstream:      up,
	}
	if this.Result == RunFailure {
		r := this
		s.LastFailure = &r
	}
	for _, r := range recent {
		if r.Result != RunFailure {
			continue
		}
		if s.LastFailure == nil || r.At.After(s.LastFailure.At) {
			r := r
			s.LastFailure = &r
		}
	}
	if m != nil {
		s.Manifest = &ManifestInfo{Serial: m.Serial, IssuedAt: m.IssuedAt, ExpiresAt: m.ExpiresAt}
		for key, img := range m.Images {
			tracks := map[string]TrackState{}
			for name, tr := range img.Tracks {
				tracks[name] = TrackState{Canary: refOf(tr.Canary), Stable: refOf(tr.Stable)}
			}
			s.Channels[key] = tracks
		}
	}
	return s
}

func refOf(r *Release) *Ref {
	if r == nil {
		return nil
	}
	return &Ref{Version: r.Version, Digest: r.Digest}
}
