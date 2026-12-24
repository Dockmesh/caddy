package channel

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	t0 = time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)
	dA = "sha256:" + strings.Repeat("a", 64)
	dB = "sha256:" + strings.Repeat("b", 64)
	dC = "sha256:" + strings.Repeat("c", 64)
)

// stableAt returns a manifest whose 2.11.x track has dA stable and dB on
// canary, with every required check passed except the ones in skip.
func stableAt(t *testing.T, security bool, skip ...string) *Manifest {
	t.Helper()
	m := New()
	if err := m.Canary(ImageDockmesh, "2.11.8", dA, false, &Inputs{Caddy: "2.11.8", Go: "go1.27.4"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := m.Promote(ImageDockmesh, "2.11.x", dA, t0); err != nil {
		t.Fatal(err)
	}
	if err := m.Canary(ImageDockmesh, "2.11.9", dB, security, &Inputs{Caddy: "2.11.9", Go: "go1.27.5", Commit: "c0ffee"}, t0); err != nil {
		t.Fatal(err)
	}
	for _, c := range RequiredChecks {
		if slices.Contains(skip, c) {
			continue
		}
		if _, err := m.Report(ImageDockmesh, "2.11.x", dB, c, true, t0); err != nil {
			t.Fatal(err)
		}
	}
	m.Finish(t0)
	return m
}

func TestTrackOf(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"2.11.9", "2.11.x", false},
		{"2.12.0", "2.12.x", false},
		{"10.0.1", "10.0.x", false},
		{"2.11", "", true},
		{"v2.11.9", "", true},
		{"2.11.9-beta.1", "", true},
	}
	for _, tt := range tests {
		got, err := TrackOf(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("TrackOf(%q) = %q, %v; want %q, err %t", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestFinishSerialAlwaysRises(t *testing.T) {
	m := New()
	m.Finish(t0)
	first := m.Serial
	if first != t0.Unix() {
		t.Fatalf("serial = %d, want %d", first, t0.Unix())
	}
	m.Finish(t0)
	if m.Serial != first+1 {
		t.Fatalf("same second: serial = %d, want %d", m.Serial, first+1)
	}
	m.Finish(t0.Add(-time.Hour))
	if m.Serial != first+2 {
		t.Fatalf("clock went back: serial = %d, want %d", m.Serial, first+2)
	}
	if got := m.ExpiresAt.Sub(m.IssuedAt); got != 7*24*time.Hour {
		t.Fatalf("expiry window = %v, want 168h", got)
	}
}

func TestResignDue(t *testing.T) {
	m := New()
	m.Finish(t0)
	tests := []struct {
		after time.Duration
		want  bool
	}{
		{0, false},
		{23*time.Hour + 59*time.Minute, false},
		{24 * time.Hour, true},
		{3 * 24 * time.Hour, true},
	}
	for _, tt := range tests {
		if got := m.ResignDue(t0.Add(tt.after)); got != tt.want {
			t.Errorf("ResignDue(+%v) = %t, want %t", tt.after, got, tt.want)
		}
	}
}

func TestSchedulePercent(t *testing.T) {
	tests := []struct {
		s       Schedule
		elapsed time.Duration
		want    int
	}{
		{NormalRollout, 0, 10},
		{NormalRollout, -time.Hour, 10},
		{NormalRollout, 12 * time.Hour, 55},
		{NormalRollout, 24 * time.Hour, 100},
		{NormalRollout, 48 * time.Hour, 100},
		{SecurityRollout, 0, 25},
		{SecurityRollout, time.Hour, 62},
		{SecurityRollout, 2 * time.Hour, 100},
	}
	for _, tt := range tests {
		if got := tt.s.Percent(tt.elapsed); got != tt.want {
			t.Errorf("%+v.Percent(%v) = %d, want %d", tt.s, tt.elapsed, got, tt.want)
		}
	}
}

func TestFirstPromotionGoesStraightTo100(t *testing.T) {
	m := New()
	if err := m.Canary(ImageOfficial, "2.11.9", dA, false, &Inputs{Caddy: "2.11.9"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := m.Promote(ImageOfficial, "2.11.x", dA, t0); err != nil {
		t.Fatal(err)
	}
	s := m.Images[ImageOfficial].Tracks["2.11.x"].Stable
	if s.Rollout.Percent != 100 || s.Previous != nil {
		t.Fatalf("first stable: percent %d previous %v, want 100 and none", s.Rollout.Percent, s.Previous)
	}
	if m.Images[ImageOfficial].Repository != "docker.io/library/caddy" {
		t.Fatalf("repository = %q", m.Images[ImageOfficial].Repository)
	}
}

func TestReportPromotesOnlyWhenAllChecksPass(t *testing.T) {
	m := stableAt(t, false, "gate")
	tr := m.Images[ImageDockmesh].Tracks["2.11.x"]
	if tr.Stable.Digest != dA {
		t.Fatalf("promoted before the gate passed: stable %s", tr.Stable.Digest)
	}
	res, err := m.Report(ImageDockmesh, "2.11.x", dB, "gate", true, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res != ResultPromoted {
		t.Fatalf("result = %s, want promoted", res)
	}
	s := m.Images[ImageDockmesh].Tracks["2.11.x"].Stable
	if s.Digest != dB || s.Previous == nil || s.Previous.Digest != dA {
		t.Fatalf("stable = %+v, want dB with previous dA", s)
	}
	if s.Rollout.Percent != NormalRollout.Start || !s.Rollout.Started.Equal(t0.Add(time.Hour)) {
		t.Fatalf("rollout = %+v, want %d%% from promotion time", s.Rollout, NormalRollout.Start)
	}
}

func TestSecurityPromotionUsesFastSchedule(t *testing.T) {
	m := stableAt(t, true)
	s := m.Images[ImageDockmesh].Tracks["2.11.x"].Stable
	if s.Digest != dB || s.Rollout.Percent != SecurityRollout.Start {
		t.Fatalf("stable %s at %d%%, want dB at %d%%", s.Digest, s.Rollout.Percent, SecurityRollout.Start)
	}
	if !m.Tick(t0.Add(2 * time.Hour)) {
		t.Fatal("tick after 2h changed nothing")
	}
	if p := m.Images[ImageDockmesh].Tracks["2.11.x"].Stable.Rollout.Percent; p != 100 {
		t.Fatalf("percent after 2h = %d, want 100", p)
	}
}

func TestReport(t *testing.T) {
	tests := []struct {
		name       string
		digest     string
		check      string
		pass       bool
		want       Result
		wantErr    bool
		wantStable string
		wantCanary string
	}{
		{"unknown check", dB, "manual", true, "", true, dA, dB},
		{"pass for an old canary", dC, "lab", true, ResultStale, false, dA, dB},
		{"fail for an unknown digest", dC, "lab", false, ResultStale, false, dA, dB},
		{"fail before promotion withdraws the canary", dB, "lab", false, ResultWithdrawn, false, dA, dA},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := New()
			if err := m.Canary(ImageDockmesh, "2.11.8", dA, false, nil, t0); err != nil {
				t.Fatal(err)
			}
			if err := m.Promote(ImageDockmesh, "2.11.x", dA, t0); err != nil {
				t.Fatal(err)
			}
			if err := m.Canary(ImageDockmesh, "2.11.9", dB, false, &Inputs{Caddy: "2.11.9", Go: "go1.27.5", Commit: "c0ffee"}, t0); err != nil {
				t.Fatal(err)
			}
			res, err := m.Report(ImageDockmesh, "2.11.x", tt.digest, tt.check, tt.pass, t0)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %t", err, tt.wantErr)
			}
			if res != tt.want {
				t.Fatalf("result = %q, want %q", res, tt.want)
			}
			tr := m.Images[ImageDockmesh].Tracks["2.11.x"]
			if tr.Stable.Digest != tt.wantStable || tr.Canary.Digest != tt.wantCanary {
				t.Fatalf("stable %s canary %s, want %s %s", tr.Stable.Digest, tr.Canary.Digest, tt.wantStable, tt.wantCanary)
			}
		})
	}
}

func TestFailNeverWithdrawsStable(t *testing.T) {
	for _, newerCanary := range []bool{false, true} {
		m := stableAt(t, false)
		if newerCanary {
			if err := m.Canary(ImageDockmesh, "2.11.10", dC, false, nil, t0); err != nil {
				t.Fatal(err)
			}
		}
		before, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		for _, check := range RequiredChecks {
			if _, err := m.Report(ImageDockmesh, "2.11.x", dB, check, false, t0.Add(time.Hour)); !errors.Is(err, ErrStable) {
				t.Fatalf("newer canary %t, %s: err = %v, want ErrStable", newerCanary, check, err)
			}
		}
		after, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Fatalf("newer canary %t: manifest changed:\n%s", newerCanary, after)
		}
	}
}

func TestKillAfterPromotionRollsStableBack(t *testing.T) {
	m := stableAt(t, false)
	if err := m.Kill(ImageDockmesh, "2.11.x", dB, "broken", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tr := m.Images[ImageDockmesh].Tracks["2.11.x"]
	if tr.Stable.Digest != dA || tr.Stable.Rollout.Percent != 0 || !tr.Stable.Rollout.Halted {
		t.Fatalf("stable = %+v, want dA halted at 0%%", tr.Stable)
	}
	if tr.Canary.Digest != dA {
		t.Fatalf("canary = %s, want back on dA", tr.Canary.Digest)
	}
	if len(tr.Withdrawn) != 1 || tr.Withdrawn[0].Digest != dB {
		t.Fatalf("withdrawn = %+v, want dB", tr.Withdrawn)
	}
	if commit, ok := m.WithdrawnBuild(ImageDockmesh, "2.11.x", "2.11.9", "go1.27.5"); !ok || commit != "c0ffee" {
		t.Fatalf("withdrawn build = %q, %t; want c0ffee, true", commit, ok)
	}
	if _, ok := m.WithdrawnBuild(ImageDockmesh, "2.11.x", "2.11.9", "go1.27.6"); ok {
		t.Fatal("a different Go version counts as withdrawn")
	}
	if m.Tick(t0.Add(48 * time.Hour)) {
		t.Fatal("tick raised a halted rollout")
	}
	if err := m.Canary(ImageDockmesh, "2.11.9", dB, false, nil, t0); !errors.Is(err, ErrWithdrawn) {
		t.Fatalf("withdrawn digest back into canary: err = %v, want ErrWithdrawn", err)
	}
}

func TestKill(t *testing.T) {
	m := stableAt(t, false)
	if err := m.Kill(ImageDockmesh, "2.11.x", dA, "old request", t0); !errors.Is(err, ErrStale) {
		t.Fatalf("kill naming a digest that isn't stable: err = %v, want ErrStale", err)
	}
	if err := m.Kill(ImageDockmesh, "2.11.x", dB, "broken TLS on upgrade", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tr := m.Images[ImageDockmesh].Tracks["2.11.x"]
	if tr.Stable.Digest != dA || tr.Stable.Rollout.Percent != 0 {
		t.Fatalf("stable = %+v, want dA at 0%%", tr.Stable)
	}
	if tr.Withdrawn[0].Reason != "broken TLS on upgrade" {
		t.Fatalf("reason = %q", tr.Withdrawn[0].Reason)
	}
	if err := m.Kill(ImageDockmesh, "2.11.x", dA, "again", t0); err == nil {
		t.Fatal("kill without a previous digest succeeded")
	}
}

func TestCanaryRejectsBadInput(t *testing.T) {
	tests := []struct {
		name, image, version, digest string
	}{
		{"unknown image", "other", "2.11.9", dA},
		{"bad version", ImageDockmesh, "2.11", dA},
		{"bad digest", ImageDockmesh, "2.11.9", "sha256:1234"},
		{"tag instead of digest", ImageDockmesh, "2.11.9", "2.11.9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := New().Canary(tt.image, tt.version, tt.digest, false, nil, t0); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestParseValidates(t *testing.T) {
	good := stableAt(t, false)
	b, err := good.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	tests := []struct {
		name, from, to string
	}{
		{"schema", `"schema_version": 1`, `"schema_version": 2`},
		{"serial", `"serial": ` + strconv.FormatInt(good.Serial, 10), `"serial": 0`},
		{"repository", `"ghcr.io/dockmesh/caddy"`, `"ghcr.io/someone/caddy"`},
		{"track", `"2.11.x"`, `"latest"`},
		{"digest", dB, "sha256:zz"},
		{"percent", `"percent": 10`, `"percent": 101`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bad := strings.Replace(string(b), tt.from, tt.to, 1)
			if bad == string(b) {
				t.Fatalf("%q not found in manifest", tt.from)
			}
			if _, err := Parse([]byte(bad)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestOlderImagesAreRefused(t *testing.T) {
	tests := []struct {
		name    string
		version string
		goVer   string
		wantErr error
	}{
		{"lower Caddy patch", "2.11.8", "go1.27.9", ErrOlder},
		{"same Caddy, older Go", "2.11.9", "go1.27.4", ErrOlder},
		{"same Caddy and Go, new commit", "2.11.9", "go1.27.5", nil},
		{"newer Go", "2.11.9", "go1.27.6", nil},
		{"newer Caddy", "2.11.10", "go1.27.5", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := stableAt(t, false)
			err := m.Canary(ImageDockmesh, tt.version, dC, false, &Inputs{Caddy: tt.version, Go: tt.goVer, Commit: "beef"}, t0)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestPromoteNeedsTheCurrentCanary(t *testing.T) {
	m := stableAt(t, false, "lab", "gate")
	if err := m.Promote(ImageDockmesh, "2.11.x", dC, t0); !errors.Is(err, ErrStale) {
		t.Fatalf("promote of a digest that isn't canary: err = %v, want ErrStale", err)
	}
	if err := m.Promote(ImageDockmesh, "2.11.x", dB, t0); err != nil {
		t.Fatal(err)
	}
}

func TestKillRewritesCanaryPrevious(t *testing.T) {
	m := stableAt(t, false)
	if err := m.Canary(ImageDockmesh, "2.11.10", dC, false, &Inputs{Caddy: "2.11.10", Go: "go1.27.5"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := m.Kill(ImageDockmesh, "2.11.x", dB, "bad", t0); err != nil {
		t.Fatal(err)
	}
	c := m.Images[ImageDockmesh].Tracks["2.11.x"].Canary
	if c.Digest != dC || c.Previous == nil || c.Previous.Digest != dA {
		t.Fatalf("canary = %+v, want dC with previous dA", c)
	}
}
