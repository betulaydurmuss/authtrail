package demo

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
)

var end = time.Date(2026, 11, 30, 21, 0, 0, 0, time.UTC)

var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("10.0.4.0/24"),
}

func history(t *testing.T, seed uint64) ([]byte, []parse.Event) {
	t.Helper()
	var buf bytes.Buffer
	if err := New(seed).History(&buf, end); err != nil {
		t.Fatal(err)
	}
	p := parse.New(2026)
	p.Loc = time.UTC
	evs, st, err := p.All(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if st.Skipped != 0 {
		t.Fatalf("generator wrote %d lines the parser rejects", st.Skipped)
	}
	return buf.Bytes(), evs
}

func TestHistoryTriggersEveryScriptedRule(t *testing.T) {
	_, evs := history(t, 7)
	fired := map[string]bool{}
	for _, f := range detect.Run(evs, detect.Defaults()) {
		fired[f.Rule] = true
	}
	for _, rule := range []string{"brute-force", "password-spray", "user-enum", "distributed",
		"success-after-failures", "root-login", "off-hours", "internal-hop", "sudo-shell", "sudo-denied"} {
		if !fired[rule] {
			t.Errorf("rule %s did not fire on the demo log", rule)
		}
	}
}

func TestHistoryUsesOnlyReservedAddresses(t *testing.T) {
	_, evs := history(t, 7)
	for _, e := range evs {
		if e.Source == "" {
			continue
		}
		a := netip.MustParseAddr(e.Source)
		ok := false
		for _, p := range documentation {
			ok = ok || p.Contains(a)
		}
		if !ok {
			t.Fatalf("non-documentation address %s in %q", a, e.Raw)
		}
	}
}

func TestHistoryDeterministicAndBounded(t *testing.T) {
	a, evs := history(t, 42)
	b, _ := history(t, 42)
	if !bytes.Equal(a, b) {
		t.Fatal("same seed must give the same log")
	}
	for i, e := range evs {
		if e.Time.After(end) {
			t.Fatalf("event after end: %v", e.Time)
		}
		if i > 0 && e.Time.Before(evs[i-1].Time) {
			t.Fatal("history must be time ordered")
		}
	}
}

func TestLiveLinesParse(t *testing.T) {
	g := New(1)
	p := parse.New(2026)
	n := 0
	for i := range 500 {
		for _, l := range g.Live(end.Add(time.Duration(i) * time.Second)) {
			if _, ok := p.Line(l); !ok {
				t.Fatalf("live line rejected: %q", l)
			}
			n++
		}
	}
	if n < 300 {
		t.Fatalf("live produced only %d lines in 500 ticks", n)
	}
}
