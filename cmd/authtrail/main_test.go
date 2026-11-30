package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardAddr(t *testing.T) {
	for _, c := range []struct {
		addr   string
		remote bool
		ok     bool
	}{
		{"127.0.0.1:8740", false, true},
		{"[::1]:8740", false, true},
		{"localhost:8740", false, true},
		{"0.0.0.0:8740", false, false},
		{":8740", false, false},
		{"192.0.2.5:8740", false, false},
		{"0.0.0.0:8740", true, true},
		{"nonsense", true, false},
	} {
		err := guardAddr(c.addr, c.remote)
		if (err == nil) != c.ok {
			t.Errorf("guardAddr(%q, %v) = %v", c.addr, c.remote, err)
		}
	}
}

func TestParseHours(t *testing.T) {
	if a, b, err := parseHours("8-18"); err != nil || a != 8 || b != 18 {
		t.Fatalf("8-18: %d %d %v", a, b, err)
	}
	for _, bad := range []string{"18-8", "x", "0-25", "-1-4"} {
		if _, _, err := parseHours(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestPanelURL(t *testing.T) {
	if got := panelURL("127.0.0.1:8740", "a b"); got != "http://127.0.0.1:8740/?token=a+b" {
		t.Fatalf("url: %s", got)
	}
}

func TestDemoThenScan(t *testing.T) {
	log := filepath.Join(t.TempDir(), "auth.log")
	var out, errb bytes.Buffer
	if code := run([]string{"demo", "-seed", "3", "-end", "2026-11-30T21:00:00Z", "-out", log}, &out, &errb); code != 0 {
		t.Fatalf("demo exit %d: %s", code, errb.String())
	}
	if info, err := os.Stat(log); err != nil || info.Size() == 0 {
		t.Fatalf("demo file: %v", err)
	}
	out.Reset()
	if code := run([]string{"scan", "-year", "2026", "-format", "markdown", log}, &out, &errb); code != 0 {
		t.Fatalf("scan exit %d: %s", code, errb.String())
	}
	for _, want := range []string{"# authtrail report", "success-after-failures", "T1110.003"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("scan output lacks %q", want)
		}
	}
	if code := run([]string{"scan", "-fail-on", "critical", log}, &out, &errb); code != 1 {
		t.Fatalf("-fail-on critical should exit 1, got %d", code)
	}
}

func TestUsageAndUnknown(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "serve") {
		t.Fatalf("usage: %d %s", code, errb.String())
	}
	if code := run([]string{"nope"}, &out, &errb); code != 2 {
		t.Fatalf("unknown: %d", code)
	}
	if code := run([]string{"scan"}, &out, &errb); code != 2 {
		t.Fatalf("scan without files: %d", code)
	}
	out.Reset()
	if code := run([]string{"rules"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "password-spray") {
		t.Fatalf("rules: %d", code)
	}
}
