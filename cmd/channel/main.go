// Command channel edits the channel manifest for the release workflow.
//
//	channel <op> -in channel.json -out next.json [flags]
//
// Ops: canary, report, promote, kill, tick, validate, show, status. Every
// op that writes the manifest prints "changed=true|false" (GitHub Actions
// output syntax); -out is only written when changed is true. status writes
// status.json to -out every time.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/dockmesh/caddy/internal/channel"
)

func main() {
	if err := run(os.Args[1:], time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "channel:", err)
		os.Exit(1)
	}
}

func run(args []string, now time.Time) error {
	if len(args) == 0 {
		return errors.New("usage: channel <canary|report|promote|kill|tick|validate|show|status> [flags]")
	}
	op := args[0]
	fl := flag.NewFlagSet(op, flag.ContinueOnError)
	in := fl.String("in", "", "current manifest (missing file: start a new one)")
	out := fl.String("out", "", "where to write the new manifest")
	image := fl.String("image", channel.ImageDockmesh, "dockmesh or official")
	track := fl.String("track", "", "track, e.g. 2.11.x")
	version := fl.String("version", "", "Caddy version of the new image")
	digest := fl.String("digest", "", "image index digest (canary, report, promote, kill, show withdrawn-digest)")
	security := fl.Bool("security", false, "the image fixes a security issue (faster rollout)")
	goVersion := fl.String("go", "", "Go toolchain the image was built with")
	commit := fl.String("commit", "", "source commit of the image")
	check := fl.String("check", "", "canary check name (lab or gate)")
	result := fl.String("result", "", "pass or fail")
	reason := fl.String("reason", "", "why the kill switch was used")
	field := fl.String("field", "", "show: canary.digest, canary.version, canary.go, canary.caddy, canary.commit, stable.digest, withdrawn (uses -version and -go; prints none or the commit of the withdrawn build), withdrawn-digest (uses -digest)")
	test := fl.Bool("test", false, "test channel: the dockmesh image lives in "+channel.TestRepositories[channel.ImageDockmesh])
	runs := fl.String("runs", "", "status: recent runs as printed by gh run list --json databaseId,url,conclusion,createdAt")
	upstream := fl.String("upstream", "", "status: Caddy module version list from the Go proxy (missing: unknown)")
	runID := fl.Int64("run-id", 0, "status: this run's ID")
	runURL := fl.String("run-url", "", "status: this run's URL")
	trigger := fl.String("trigger", "", "status: what started this run (hourly, daily, push, dispatch:<action>)")
	nowFlag := fl.String("now", "", "override the current time (RFC 3339, tests only)")
	if err := fl.Parse(args[1:]); err != nil {
		return err
	}
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fmt.Errorf("-now: %w", err)
		}
		now = t
	}
	now = now.UTC().Truncate(time.Second)
	if *test {
		live := channel.Repositories
		channel.Repositories = channel.TestRepositories
		defer func() { channel.Repositories = live }()
	}

	if *in == "" {
		return errors.New("-in is required")
	}
	if op == "status" {
		return writeStatus(*in, *out, *runs, *upstream, *track, *result, *trigger, *runURL, *runID, now)
	}
	m, err := load(*in, op == "canary")
	if err != nil {
		return err
	}

	changed := false
	switch op {
	case "validate":
		fmt.Println("ok")
		return nil
	case "show":
		return show(m, *image, *track, *field, *version, *goVersion, *digest)
	case "canary":
		before := snapshot(m)
		inputs := &channel.Inputs{Caddy: *version, Go: *goVersion, Commit: *commit}
		if *image == channel.ImageOfficial {
			inputs = &channel.Inputs{Caddy: *version}
		}
		err := m.Canary(*image, *version, *digest, *security, inputs, now)
		if errors.Is(err, channel.ErrWithdrawn) {
			fmt.Printf("::warning::not added to canary: %v\n", err)
			err = nil
		}
		if err != nil {
			return err
		}
		changed = snapshot(m) != before
	case "report":
		var pass bool
		switch *result {
		case "pass":
			pass = true
		case "fail":
		default:
			return fmt.Errorf("-result must be pass or fail, got %q", *result)
		}
		res, err := m.Report(*image, *track, *digest, *check, pass, now)
		if err != nil {
			return err
		}
		fmt.Printf("result=%s\n", res)
		changed = res != channel.ResultStale
	case "promote", "kill":
		var err error
		if op == "promote" {
			err = m.Promote(*image, *track, *digest, now)
		} else {
			if *reason == "" {
				return errors.New("-reason is required")
			}
			err = m.Kill(*image, *track, *digest, *reason, now)
		}
		if errors.Is(err, channel.ErrStale) {
			fmt.Printf("::warning::nothing to do: %v\n", err)
			fmt.Println("result=stale")
			err = nil
			break
		}
		if err != nil {
			return err
		}
		changed = true
	case "tick":
		changed = m.Tick(now) || m.ResignDue(now)
	default:
		return fmt.Errorf("unknown op %q", op)
	}

	fmt.Printf("changed=%t\n", changed)
	if !changed {
		return nil
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	m.Finish(now)
	if err := m.Validate(); err != nil {
		return fmt.Errorf("new manifest is invalid: %w", err)
	}
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	return os.WriteFile(*out, b, 0o644)
}

func load(path string, allowNew bool) (*channel.Manifest, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && allowNew {
		return channel.New(), nil
	}
	if err != nil {
		return nil, err
	}
	return channel.Parse(b)
}

func snapshot(m *channel.Manifest) string {
	b, err := m.Marshal()
	if err != nil {
		return ""
	}
	return string(b)
}

func show(m *channel.Manifest, image, track, field, caddy, goVersion, digest string) error {
	tr := m.Images[image].Tracks[track]
	c := tr.Canary
	var v string
	switch field {
	case "canary.digest":
		if c != nil {
			v = c.Digest
		}
	case "canary.version":
		if c != nil {
			v = c.Version
		}
	case "canary.go":
		if c != nil && c.Inputs != nil {
			v = c.Inputs.Go
		}
	case "canary.caddy":
		if c != nil && c.Inputs != nil {
			v = c.Inputs.Caddy
		}
	case "canary.commit":
		if c != nil && c.Inputs != nil {
			v = c.Inputs.Commit
		}
	case "stable.digest":
		if tr.Stable != nil {
			v = tr.Stable.Digest
		}
	case "withdrawn":
		// "none" when not withdrawn, else the commit of the withdrawn build.
		v = "none"
		if commit, ok := m.WithdrawnBuild(image, track, caddy, goVersion); ok {
			v = commit
		}
	case "withdrawn-digest":
		v = fmt.Sprint(m.DigestWithdrawn(image, track, digest))
	default:
		return fmt.Errorf("unknown -field %q", field)
	}
	fmt.Println(v)
	return nil
}

// ghRun is one entry of gh run list --json databaseId,url,conclusion,createdAt.
type ghRun struct {
	ID         int64     `json:"databaseId"`
	URL        string    `json:"url"`
	Conclusion string    `json:"conclusion"`
	CreatedAt  time.Time `json:"createdAt"`
}

func writeStatus(in, out, runsPath, upstreamPath, track, result, trigger, runURL string, runID int64, now time.Time) error {
	if out == "" {
		return errors.New("-out is required")
	}
	if result != channel.RunSuccess && result != channel.RunFailure {
		return fmt.Errorf("-result must be %s or %s, got %q", channel.RunSuccess, channel.RunFailure, result)
	}
	if !channel.ValidTrack(track) {
		return fmt.Errorf("bad -track %q", track)
	}
	m, err := load(in, true)
	if err != nil {
		return err
	}
	if m.Serial == 0 {
		m = nil
	}

	var recent []channel.Run
	if runsPath != "" {
		b, err := os.ReadFile(runsPath)
		if err != nil {
			return err
		}
		var list []ghRun
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("%s: %w", runsPath, err)
		}
		for _, r := range list {
			if r.ID == runID || r.Conclusion == "" {
				continue
			}
			res := channel.RunSuccess
			if channel.FailedConclusion(r.Conclusion) {
				res = channel.RunFailure
			}
			recent = append(recent, channel.Run{ID: r.ID, URL: r.URL, Result: res, At: r.CreatedAt.UTC()})
		}
	}

	up := channel.Upstream{Track: track}
	if upstreamPath != "" {
		b, err := os.ReadFile(upstreamPath)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if len(b) > 0 {
			up.NewestPatch, up.Newest = channel.NewestVersions(strings.Split(string(b), "\n"), track)
			up.NewMinor = channel.NewMinor(track, up.Newest)
			up.CheckedAt = now
		}
	}

	this := channel.Run{ID: runID, URL: runURL, Trigger: trigger, Result: result, At: now}
	b, err := json.MarshalIndent(channel.NewStatus(m, this, recent, up, now), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o644)
}
