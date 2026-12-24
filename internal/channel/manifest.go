// Package channel maintains the signed channel manifest that Dockmesh
// servers follow to update their proxy image. The schema is documented in
// docs/channel-manifest.md; this package is the only writer.
package channel

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	SchemaVersion = 1

	// Expiry is how long a server may act on a manifest. The pipeline
	// re-signs once a day, so a stale manifest means the pipeline stopped.
	Expiry = 7 * 24 * time.Hour
	// ResignAfter is when an unchanged manifest is signed again.
	ResignAfter = 24 * time.Hour

	maxWithdrawn = 100
)

var (
	// ErrWithdrawn: the digest was withdrawn and never enters a channel again.
	ErrWithdrawn = errors.New("digest was withdrawn")
	// ErrOlder: the image is older than what the track already runs. A
	// re-run of an old release run must not roll servers back.
	ErrOlder = errors.New("image is older than the current release of the track")
	// ErrStale: the request names a digest that is no longer in the channel.
	ErrStale = errors.New("digest is no longer in the channel")
	// ErrStable: a check failed for the digest that is already stable. Only
	// the kill switch withdraws a stable image.
	ErrStable = errors.New("digest is already stable, a failed check doesn't withdraw it")
)

// Image keys in Manifest.Images.
const (
	ImageDockmesh = "dockmesh"
	ImageOfficial = "official"
)

// Repositories servers pull from, by image key.
var Repositories = map[string]string{
	ImageDockmesh: "ghcr.io/dockmesh/caddy",
	ImageOfficial: "docker.io/library/caddy",
}

// TestRepositories replace Repositories for the test channel, which no
// server follows.
var TestRepositories = map[string]string{
	ImageDockmesh: "ghcr.io/dockmesh/caddy-test",
	ImageOfficial: "docker.io/library/caddy",
}

// RequiredChecks must all report "pass" for a canary before it is promoted
// to stable.
var RequiredChecks = []string{"lab", "gate"}

// Schedule is a rollout: stable starts at Start percent and reaches 100
// after Duration.
type Schedule struct {
	Start    int
	Duration time.Duration
}

var (
	NormalRollout   = Schedule{Start: 10, Duration: 24 * time.Hour}
	SecurityRollout = Schedule{Start: 25, Duration: 2 * time.Hour}
)

type Manifest struct {
	SchemaVersion int              `json:"schema_version"`
	Serial        int64            `json:"serial"`
	IssuedAt      time.Time        `json:"issued_at"`
	ExpiresAt     time.Time        `json:"expires_at"`
	Images        map[string]Image `json:"images"`
}

type Image struct {
	Repository string           `json:"repository"`
	Tracks     map[string]Track `json:"tracks"`
}

type Track struct {
	Canary *Release `json:"canary,omitempty"`
	Stable *Release `json:"stable,omitempty"`
	// Withdrawn digests must not run: a server on one of them moves to the
	// stable digest at once, regardless of its rollout number.
	Withdrawn []Withdrawn `json:"withdrawn,omitempty"`
}

type Release struct {
	Version  string    `json:"version"`
	Digest   string    `json:"digest"`
	Previous *Ref      `json:"previous,omitempty"`
	Security bool      `json:"security"`
	Since    time.Time `json:"since"`
	Rollout  Rollout   `json:"rollout"`
	// Checks holds the canary checks that passed, by name.
	Checks map[string]string `json:"checks,omitempty"`
	Inputs *Inputs           `json:"inputs,omitempty"`
}

type Ref struct {
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type Rollout struct {
	Percent int       `json:"percent"`
	Started time.Time `json:"started"`
	Halted  bool      `json:"halted,omitempty"`
}

// Inputs record what an image was built from, so the daily check can tell
// whether a rebuild would change anything.
type Inputs struct {
	Caddy  string `json:"caddy"`
	Go     string `json:"go,omitempty"`
	Commit string `json:"commit,omitempty"`
}

type Withdrawn struct {
	Version string    `json:"version"`
	Digest  string    `json:"digest"`
	At      time.Time `json:"at"`
	Reason  string    `json:"reason"`
	Inputs  *Inputs   `json:"inputs,omitempty"`
}

var (
	digestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	trackRe   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.x$`)
)

// TrackOf returns the track of a Caddy version: "2.11.9" is in "2.11.x".
func TrackOf(version string) (string, error) {
	if !versionRe.MatchString(version) {
		return "", fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", version)
	}
	return version[:strings.LastIndexByte(version, '.')] + ".x", nil
}

// ValidTrack reports whether track has the form MAJOR.MINOR.x.
func ValidTrack(track string) bool { return trackRe.MatchString(track) }

// New returns an empty manifest; Finish gives it a serial and expiry.
func New() *Manifest {
	return &Manifest{SchemaVersion: SchemaVersion, Images: map[string]Image{}}
}

func Parse(b []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (m *Manifest) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func (m *Manifest) Validate() error {
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version %d, want %d", m.SchemaVersion, SchemaVersion)
	}
	if m.Serial <= 0 {
		return errors.New("serial must be positive")
	}
	if !m.ExpiresAt.After(m.IssuedAt) {
		return errors.New("expires_at must be after issued_at")
	}
	for key, img := range m.Images {
		repo, ok := Repositories[key]
		if !ok {
			return fmt.Errorf("unknown image %q", key)
		}
		if img.Repository != repo {
			return fmt.Errorf("image %q: repository %q, want %q", key, img.Repository, repo)
		}
		for name, tr := range img.Tracks {
			if !trackRe.MatchString(name) {
				return fmt.Errorf("image %q: bad track %q", key, name)
			}
			for ch, r := range map[string]*Release{"canary": tr.Canary, "stable": tr.Stable} {
				if r == nil {
					continue
				}
				if err := r.validate(name); err != nil {
					return fmt.Errorf("%s %s %s: %w", key, name, ch, err)
				}
			}
			for _, w := range tr.Withdrawn {
				if !digestRe.MatchString(w.Digest) {
					return fmt.Errorf("%s %s: bad withdrawn digest %q", key, name, w.Digest)
				}
			}
		}
	}
	return nil
}

func (r *Release) validate(track string) error {
	if !digestRe.MatchString(r.Digest) {
		return fmt.Errorf("bad digest %q", r.Digest)
	}
	t, err := TrackOf(r.Version)
	if err != nil {
		return err
	}
	if t != track {
		return fmt.Errorf("version %s is not in track %s", r.Version, track)
	}
	if r.Previous != nil && !digestRe.MatchString(r.Previous.Digest) {
		return fmt.Errorf("bad previous digest %q", r.Previous.Digest)
	}
	if r.Rollout.Percent < 0 || r.Rollout.Percent > 100 {
		return fmt.Errorf("rollout percent %d out of range", r.Rollout.Percent)
	}
	return nil
}

// Finish stamps a new serial, issue time and expiry. The serial is the
// issue time in UNIX seconds but always above the previous one, so it
// keeps rising even if two runs land in the same second.
func (m *Manifest) Finish(now time.Time) {
	now = now.UTC().Truncate(time.Second)
	m.Serial = max(m.Serial+1, now.Unix())
	m.IssuedAt = now
	m.ExpiresAt = now.Add(Expiry)
}

// ResignDue reports whether an otherwise unchanged manifest must be signed
// again to stay well inside its expiry.
func (m *Manifest) ResignDue(now time.Time) bool {
	return !now.Before(m.IssuedAt.Add(ResignAfter))
}

func (m *Manifest) track(image, track string) (Track, error) {
	if _, ok := Repositories[image]; !ok {
		return Track{}, fmt.Errorf("unknown image %q", image)
	}
	if !trackRe.MatchString(track) {
		return Track{}, fmt.Errorf("bad track %q", track)
	}
	img, ok := m.Images[image]
	if !ok {
		img = Image{Repository: Repositories[image], Tracks: map[string]Track{}}
		m.Images[image] = img
	}
	return img.Tracks[track], nil
}

func (m *Manifest) setTrack(image, track string, t Track) {
	m.Images[image].Tracks[track] = t
}

// WithdrawnBuild reports whether an image built from this Caddy and Go
// version was withdrawn, and the commit of the newest such build, so the
// pipeline rebuilds the combination only after the build inputs changed.
func (m *Manifest) WithdrawnBuild(image, track, caddy, goVersion string) (commit string, ok bool) {
	tr := m.Images[image].Tracks[track]
	for _, w := range tr.Withdrawn {
		if w.Inputs != nil && w.Inputs.Caddy == caddy && w.Inputs.Go == goVersion {
			commit, ok = w.Inputs.Commit, true
		}
	}
	return commit, ok
}

// DigestWithdrawn reports whether digest is on the withdrawn list.
func (m *Manifest) DigestWithdrawn(image, track, digest string) bool {
	for _, w := range m.Images[image].Tracks[track].Withdrawn {
		if w.Digest == digest {
			return true
		}
	}
	return false
}

// olderThan reports whether the image (version, goVersion) is older than
// r: a lower Caddy patch, or the same patch built with an older Go.
func olderThan(version, goVersion string, r *Release) bool {
	if r == nil {
		return false
	}
	if c := compareDotted(version, r.Version); c != 0 {
		return c < 0
	}
	if goVersion == "" || r.Inputs == nil || r.Inputs.Go == "" {
		return false
	}
	return compareDotted(strings.TrimPrefix(goVersion, "go"), strings.TrimPrefix(r.Inputs.Go, "go")) < 0
}

// compareDotted compares dotted numeric versions; a part that isn't a
// number compares as 0.
func compareDotted(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return cmp.Compare(x, y)
		}
	}
	return 0
}

// Canary puts a new image into the canary channel. Its previous digest is
// the current stable one, which is where a failed canary goes back to.
func (m *Manifest) Canary(image, version, digest string, security bool, in *Inputs, now time.Time) error {
	track, err := TrackOf(version)
	if err != nil {
		return err
	}
	if !digestRe.MatchString(digest) {
		return fmt.Errorf("bad digest %q", digest)
	}
	tr, err := m.track(image, track)
	if err != nil {
		return err
	}
	if m.DigestWithdrawn(image, track, digest) {
		return fmt.Errorf("%s: %w", digest, ErrWithdrawn)
	}
	if tr.Canary != nil && tr.Canary.Digest == digest {
		return nil
	}
	if tr.Stable != nil && tr.Stable.Digest == digest {
		return fmt.Errorf("%s is already stable", digest)
	}
	goVersion := ""
	if in != nil {
		goVersion = in.Go
	}
	if olderThan(version, goVersion, tr.Stable) || olderThan(version, goVersion, tr.Canary) {
		return fmt.Errorf("%s %s: %w", version, goVersion, ErrOlder)
	}
	var prev *Ref
	if tr.Stable != nil {
		prev = &Ref{Version: tr.Stable.Version, Digest: tr.Stable.Digest}
	}
	tr.Canary = &Release{
		Version:  version,
		Digest:   digest,
		Previous: prev,
		Security: security,
		Since:    now,
		Rollout:  Rollout{Percent: 100, Started: now},
		Inputs:   in,
	}
	m.setTrack(image, track, tr)
	return nil
}

// Result is what Report did.
type Result string

const (
	ResultRecorded  Result = "recorded"
	ResultPromoted  Result = "promoted"
	ResultWithdrawn Result = "withdrawn"
	ResultStale     Result = "stale"
)

// Report records a canary check. When every required check passed, the
// canary is promoted. A failure withdraws the canary; once the digest is
// stable it changes nothing and returns ErrStable.
func (m *Manifest) Report(image, track, digest, check string, pass bool, now time.Time) (Result, error) {
	if !slices.Contains(RequiredChecks, check) {
		return "", fmt.Errorf("unknown check %q", check)
	}
	tr, err := m.track(image, track)
	if err != nil {
		return "", err
	}
	if !pass {
		if tr.Stable != nil && tr.Stable.Digest == digest {
			return "", fmt.Errorf("check %s failed for %s: %w", check, digest, ErrStable)
		}
		if tr.Canary == nil || tr.Canary.Digest != digest {
			return ResultStale, nil
		}
		if err := m.withdraw(image, track, digest, "check "+check+" failed", now); err != nil {
			return "", err
		}
		return ResultWithdrawn, nil
	}
	if tr.Canary == nil || tr.Canary.Digest != digest {
		return ResultStale, nil
	}
	if tr.Canary.Checks == nil {
		tr.Canary.Checks = map[string]string{}
	}
	tr.Canary.Checks[check] = "pass"
	m.setTrack(image, track, tr)
	for _, c := range RequiredChecks {
		if tr.Canary.Checks[c] != "pass" {
			return ResultRecorded, nil
		}
	}
	if tr.Stable != nil && tr.Stable.Digest == digest {
		return ResultRecorded, nil
	}
	if err := m.Promote(image, track, digest, now); err != nil {
		return "", err
	}
	return ResultPromoted, nil
}

// Promote makes the canary the stable release and starts its rollout.
// digest must be the current canary, so repeating an old request can't
// promote whatever is on canary by then.
func (m *Manifest) Promote(image, track, digest string, now time.Time) error {
	tr, err := m.track(image, track)
	if err != nil {
		return err
	}
	if tr.Canary == nil || tr.Canary.Digest != digest {
		return fmt.Errorf("%s: %w", digest, ErrStale)
	}
	c := tr.Canary
	if tr.Stable != nil && tr.Stable.Digest == c.Digest {
		return fmt.Errorf("%s is already stable", c.Digest)
	}
	goVersion := ""
	if c.Inputs != nil {
		goVersion = c.Inputs.Go
	}
	if olderThan(c.Version, goVersion, tr.Stable) {
		return fmt.Errorf("%s %s: %w", c.Version, goVersion, ErrOlder)
	}
	var prev *Ref
	if tr.Stable != nil {
		prev = &Ref{Version: tr.Stable.Version, Digest: tr.Stable.Digest}
	}
	sched := NormalRollout
	if c.Security {
		sched = SecurityRollout
	}
	pct := sched.Start
	if prev == nil {
		// Nothing to stage against: a server without a stable digest has
		// no image from this track yet.
		pct = 100
	}
	tr.Stable = &Release{
		Version:  c.Version,
		Digest:   c.Digest,
		Previous: prev,
		Security: c.Security,
		Since:    now,
		Rollout:  Rollout{Percent: pct, Started: now},
		Inputs:   c.Inputs,
	}
	m.setTrack(image, track, tr)
	return nil
}

// Kill is the kill switch: stable goes back to its previous digest, digest
// is withdrawn and the rollout stops at 0 %. digest must be the current
// stable one, so repeating an old kill doesn't hit a newer release.
func (m *Manifest) Kill(image, track, digest, reason string, now time.Time) error {
	tr, err := m.track(image, track)
	if err != nil {
		return err
	}
	if tr.Stable == nil || tr.Stable.Digest != digest {
		return fmt.Errorf("%s: %w", digest, ErrStale)
	}
	return m.withdraw(image, track, digest, reason, now)
}

func (m *Manifest) withdraw(image, track, digest, reason string, now time.Time) error {
	tr, err := m.track(image, track)
	if err != nil {
		return err
	}
	w := Withdrawn{Digest: digest, At: now, Reason: reason}

	if s := tr.Stable; s != nil && s.Digest == digest {
		if s.Previous == nil {
			return fmt.Errorf("%s %s: stable has no previous digest to go back to", image, track)
		}
		w.Version, w.Inputs = s.Version, s.Inputs
		tr.Stable = &Release{
			Version:  s.Previous.Version,
			Digest:   s.Previous.Digest,
			Security: s.Security,
			Since:    now,
			Rollout:  Rollout{Percent: 0, Started: now, Halted: true},
		}
	}
	if c := tr.Canary; c != nil && c.Digest == digest {
		w.Version, w.Inputs = c.Version, c.Inputs
		tr.Canary = nil
		if tr.Stable != nil {
			tr.Canary = &Release{
				Version: tr.Stable.Version,
				Digest:  tr.Stable.Digest,
				Since:   now,
				Rollout: Rollout{Percent: 100, Started: now},
			}
		}
	}
	if w.Version == "" {
		return fmt.Errorf("%s is neither canary nor stable in %s %s", digest, image, track)
	}
	if c := tr.Canary; c != nil && c.Previous != nil && c.Previous.Digest == digest {
		c.Previous = nil
		if tr.Stable != nil {
			c.Previous = &Ref{Version: tr.Stable.Version, Digest: tr.Stable.Digest}
		}
	}
	tr.Withdrawn = append(tr.Withdrawn, w)
	if n := len(tr.Withdrawn); n > maxWithdrawn {
		tr.Withdrawn = tr.Withdrawn[n-maxWithdrawn:]
	}
	m.setTrack(image, track, tr)
	return nil
}

// Tick raises stable rollout percentages by elapsed time and reports
// whether anything changed.
func (m *Manifest) Tick(now time.Time) bool {
	changed := false
	for _, key := range sortedKeys(m.Images) {
		img := m.Images[key]
		for _, name := range sortedKeys(img.Tracks) {
			tr := img.Tracks[name]
			s := tr.Stable
			if s == nil || s.Rollout.Halted || s.Rollout.Percent >= 100 {
				continue
			}
			sched := NormalRollout
			if s.Security {
				sched = SecurityRollout
			}
			if p := sched.Percent(now.Sub(s.Rollout.Started)); p > s.Rollout.Percent {
				s.Rollout.Percent = p
				changed = true
			}
		}
	}
	return changed
}

// Percent is the rollout percentage after elapsed time.
func (s Schedule) Percent(elapsed time.Duration) int {
	if elapsed <= 0 {
		return s.Start
	}
	if elapsed >= s.Duration {
		return 100
	}
	return s.Start + int(int64(100-s.Start)*int64(elapsed)/int64(s.Duration))
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
