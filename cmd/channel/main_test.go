package main

import (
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
