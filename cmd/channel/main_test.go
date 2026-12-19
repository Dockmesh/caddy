package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dockmesh/caddy/internal/channel"
)

var t0 = time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)

func TestRunWritesOnlyOnChange(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, "channel.json")
	next := filepath.Join(dir, "next.json")
	digest := "sha256:" + strings.Repeat("a", 64)

	steps := []struct {
		name      string
		args      []string
		at        time.Time
		wantWrite bool
		wantErr   bool
	}{
		{"canary on a missing file starts a manifest", []string{"canary", "-version", "2.11.9", "-digest", digest, "-go", "go1.27.5"}, t0, true, false},
		{"same canary again changes nothing", []string{"canary", "-version", "2.11.9", "-digest", digest, "-go", "go1.27.5"}, t0.Add(time.Minute), false, false},
		{"tick within a day changes nothing", []string{"tick"}, t0.Add(time.Hour), false, false},
		{"tick after a day re-signs", []string{"tick"}, t0.Add(25 * time.Hour), true, false},
		{"report for a stale digest", []string{"report", "-track", "2.11.x", "-digest", "sha256:" + strings.Repeat("b", 64), "-check", "lab", "-result", "pass"}, t0.Add(26 * time.Hour), false, false},
		{"report with a bad result", []string{"report", "-track", "2.11.x", "-digest", digest, "-check", "lab", "-result", "ok"}, t0.Add(26 * time.Hour), false, true},
		{"kill without stable changes nothing", []string{"kill", "-track", "2.11.x", "-reason", "x"}, t0.Add(26 * time.Hour), false, false},
		{"promote of a digest that isn't canary", []string{"promote", "-track", "2.11.x", "-digest", "sha256:" + strings.Repeat("b", 64)}, t0.Add(27 * time.Hour), false, false},
		{"manual promote", []string{"promote", "-track", "2.11.x", "-digest", digest}, t0.Add(27 * time.Hour), true, false},
		{"kill of a digest that isn't stable", []string{"kill", "-track", "2.11.x", "-digest", "sha256:" + strings.Repeat("b", 64), "-reason", "x"}, t0.Add(28 * time.Hour), false, false},
	}
	var lastSerial int64
	for _, s := range steps {
		os.Remove(next)
		args := append(s.args, "-in", cur, "-out", next)
		err := run(args, s.at)
		if (err != nil) != s.wantErr {
			t.Fatalf("%s: err = %v, wantErr %t", s.name, err, s.wantErr)
		}
		b, rerr := os.ReadFile(next)
		if wrote := rerr == nil; wrote != s.wantWrite {
			t.Fatalf("%s: wrote = %t, want %t", s.name, wrote, s.wantWrite)
		}
		if !s.wantWrite {
			continue
		}
		m, err := channel.Parse(b)
		if err != nil {
			t.Fatalf("%s: written manifest invalid: %v", s.name, err)
		}
		if m.Serial <= lastSerial {
			t.Fatalf("%s: serial %d not above %d", s.name, m.Serial, lastSerial)
		}
		lastSerial = m.Serial
		if err := os.Rename(next, cur); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunRefusesMissingManifestExceptForCanary(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.json")
	for _, op := range []string{"tick", "report", "promote", "kill", "validate", "show"} {
		if err := run([]string{op, "-in", missing}, t0); err == nil {
			t.Errorf("%s on a missing manifest succeeded", op)
		}
	}
}

func TestRunStatus(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, "channel.json")
	out := filepath.Join(dir, "status.json")
	runs := filepath.Join(dir, "runs.json")
	upstream := filepath.Join(dir, "versions.txt")
	digest := "sha256:" + strings.Repeat("a", 64)
	if err := run([]string{"canary", "-test", "-in", cur, "-out", cur, "-version", "2.11.8", "-digest", digest, "-go", "go1.27.5"}, t0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runs, []byte(`[
		{"databaseId": 7, "url": "u7", "conclusion": "", "createdAt": "2026-12-19T02:00:00Z"},
		{"databaseId": 6, "url": "u6", "conclusion": "cancelled", "createdAt": "2026-12-19T01:00:00Z"},
		{"databaseId": 5, "url": "u5", "conclusion": "failure", "createdAt": "2026-12-18T04:37:00Z"},
		{"databaseId": 4, "url": "u4", "conclusion": "success", "createdAt": "2026-12-18T03:00:00Z"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upstream, []byte("v2.11.8\nv2.11.9\nv2.12.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	args := []string{"status", "-test", "-in", cur, "-out", out, "-runs", runs, "-upstream", upstream,
		"-track", "2.11.x", "-run-id", "7", "-run-url", "u7", "-trigger", "daily", "-result", "success"}
	if err := run(args, t0); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var s channel.Status
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s.LastRun.ID != 7 || s.LastRun.Trigger != "daily" || s.LastRun.Result != "success" {
		t.Errorf("last run %+v", s.LastRun)
	}
	if s.LastFailure == nil || s.LastFailure.ID != 5 {
		t.Errorf("last failure %+v, want run 5", s.LastFailure)
	}
	if s.Upstream.NewestPatch != "2.11.9" || s.Upstream.NewMinor != "2.12" {
		t.Errorf("upstream %+v, want patch 2.11.9 and minor 2.12", s.Upstream)
	}
	if s.Manifest == nil || s.Channels["dockmesh"]["2.11.x"].Canary.Version != "2.11.8" {
		t.Errorf("manifest %+v channels %+v", s.Manifest, s.Channels)
	}

	missing := filepath.Join(dir, "none.txt")
	for _, bad := range [][]string{
		{"-result", "ok"},
		{"-track", "2.11"},
		{"-upstream", missing},
	} {
		a := append(append([]string{}, args...), bad...)
		err := run(a, t0)
		if bad[0] == "-upstream" {
			if err != nil {
				t.Errorf("a missing upstream list must leave upstream unknown, got %v", err)
			}
			continue
		}
		if err == nil {
			t.Errorf("status with %v succeeded", bad)
		}
	}
}

func TestStatusWithoutManifest(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "status.json")
	err := run([]string{"status", "-in", filepath.Join(dir, "none.json"), "-out", out, "-track", "2.11.x", "-result", "failure", "-run-id", "3"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"manifest": null`) || !strings.Contains(string(b), `"last_failure": {`) {
		t.Errorf("status without a manifest:\n%s", b)
	}
}
