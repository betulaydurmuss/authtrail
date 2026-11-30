package detect

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/parse"
)

var t0 = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func ev(kind parse.Kind, sec int, user, src string) parse.Event {
	return parse.Event{
		Time: t0.Add(time.Duration(sec) * time.Second), Host: "web1", Program: "sshd",
		Kind: kind, User: user, Source: src, Method: "password",
		Raw: fmt.Sprintf("%s %s %s %s", kind, user, src, t0.Add(time.Duration(sec)*time.Second).Format(time.TimeOnly)),
	}
}

func byRule(fs []Finding, rule string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestBruteForce(t *testing.T) {
	var evs []parse.Event
	for i := range 10 {
		evs = append(evs, ev(parse.KindFailed, i*5, "root", "203.0.113.45"))
	}
	fs := byRule(Run(evs, Defaults()), "brute-force")
	if len(fs) != 1 {
		t.Fatalf("want 1 brute-force finding, got %d", len(fs))
	}
	f := fs[0]
	if f.Count != 10 || f.Severity != High || f.Technique.ID != "T1110.001" || f.Source != "203.0.113.45" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if len(f.Evidence) != maxEvidence || f.Evidence[maxEvidence-1] != evs[9].Raw {
		t.Fatalf("evidence should keep the first lines and the last one: %v", f.Evidence)
	}
}

func TestBelowThresholdIsQuiet(t *testing.T) {
	var evs []parse.Event
	for i := range 7 {
		evs = append(evs, ev(parse.KindFailed, i*5, "alice", "198.51.100.7"))
	}
	if fs := Run(evs, Defaults()); len(fs) != 0 {
		t.Fatalf("expected no findings, got %+v", fs)
	}
}

func TestGapSplitsBursts(t *testing.T) {
	var evs []parse.Event
	for i := range 8 {
		evs = append(evs, ev(parse.KindFailed, i*5, "admin", "192.0.2.10"))
	}
	for i := range 8 {
		evs = append(evs, ev(parse.KindFailed, 3600+i*5, "admin", "192.0.2.10"))
	}
	if n := len(byRule(Run(evs, Defaults()), "brute-force")); n != 2 {
		t.Fatalf("two bursts an hour apart should give 2 findings, got %d", n)
	}
}

func TestPasswordSpray(t *testing.T) {
	var evs []parse.Event
	for i, u := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
		evs = append(evs, ev(parse.KindFailed, i*20, u, "203.0.113.77"))
	}
	fs := Run(evs, Defaults())
	if len(byRule(fs, "password-spray")) != 1 || len(byRule(fs, "brute-force")) != 0 {
		t.Fatalf("spray misclassified: %+v", fs)
	}
}

func TestEnumeration(t *testing.T) {
	var evs []parse.Event
	for i, u := range []string{"oracle", "pi", "test", "ubuntu", "git"} {
		evs = append(evs, ev(parse.KindInvalidUser, i, u, "192.0.2.33"))
	}
	fs := byRule(Run(evs, Defaults()), "user-enum")
	if len(fs) != 1 || fs[0].Severity != Low || len(fs[0].Users) != 5 {
		t.Fatalf("enum: %+v", fs)
	}
}

func TestDistributed(t *testing.T) {
	var evs []parse.Event
	for i := range 8 {
		evs = append(evs, ev(parse.KindFailed, i*30, "admin", fmt.Sprintf("203.0.113.%d", 100+i%4)))
	}
	fs := byRule(Run(evs, Defaults()), "distributed")
	if len(fs) != 1 || len(fs[0].Sources) != 4 || fs[0].Source != "" {
		t.Fatalf("distributed: %+v", fs)
	}
}

func TestSuccessAfterFailuresAndHop(t *testing.T) {
	var evs []parse.Event
	for i := range 6 {
		evs = append(evs, ev(parse.KindFailed, i*10, "deploy", "203.0.113.45"))
	}
	evs = append(evs, ev(parse.KindAccepted, 70, "deploy", "203.0.113.45"))
	evs = append(evs, ev(parse.KindAccepted, 400, "deploy", "10.0.4.12"))
	fs := Run(evs, Defaults())
	wins := byRule(fs, "success-after-failures")
	if len(wins) != 1 || wins[0].Severity != Critical || wins[0].Count != 7 {
		t.Fatalf("win: %+v", wins)
	}
	if fs[0].Rule != "success-after-failures" {
		t.Fatalf("critical finding must sort first, got %s", fs[0].Rule)
	}
	if hop := byRule(fs, "internal-hop"); len(hop) != 1 || hop[0].Source != "10.0.4.12" {
		t.Fatalf("hop: %+v", hop)
	}
}

func TestRootAndOffHours(t *testing.T) {
	e := ev(parse.KindAccepted, 0, "root", "198.51.100.7")
	e.Time = time.Date(2026, 11, 30, 3, 12, 0, 0, time.UTC)
	fs := Run([]parse.Event{e}, Defaults())
	if len(byRule(fs, "root-login")) != 1 || len(byRule(fs, "off-hours")) != 1 {
		t.Fatalf("root/off-hours: %+v", fs)
	}
}

func TestSudo(t *testing.T) {
	shell := parse.Event{Time: t0, Host: "web1", Kind: parse.KindSudo, User: "alice", Target: "root", Command: "/usr/bin/bash -i", Raw: "a"}
	benign := parse.Event{Time: t0, Host: "web1", Kind: parse.KindSudo, User: "alice", Command: "/usr/bin/apt update", Raw: "b"}
	denied := parse.Event{Time: t0, Host: "web1", Kind: parse.KindSudoFail, User: "bob", Raw: "c"}
	fs := Run([]parse.Event{shell, benign, denied}, Defaults())
	if len(byRule(fs, "sudo-shell")) != 1 || len(byRule(fs, "sudo-denied")) != 1 || len(fs) != 2 {
		t.Fatalf("sudo: %+v", fs)
	}
}

func TestIDsStableAndUnique(t *testing.T) {
	var evs []parse.Event
	for i := range 10 {
		evs = append(evs, ev(parse.KindFailed, i, "root", "203.0.113.45"))
	}
	evs = append(evs, ev(parse.KindAccepted, 20, "root", "203.0.113.45"))
	a, b := Run(evs, Defaults()), Run(evs, Defaults())
	seen := map[string]bool{}
	for i := range a {
		if a[i].ID != b[i].ID {
			t.Fatal("ids must be deterministic")
		}
		if seen[a[i].ID] {
			t.Fatalf("duplicate id %s", a[i].ID)
		}
		seen[a[i].ID] = true
	}
}

func TestSeverityJSON(t *testing.T) {
	b, _ := json.Marshal(struct{ S Severity }{High})
	if string(b) != `{"S":"high"}` {
		t.Fatalf("marshal: %s", b)
	}
	var v struct{ S Severity }
	if err := json.Unmarshal([]byte(`{"S":"CRITICAL"}`), &v); err != nil || v.S != Critical {
		t.Fatalf("unmarshal: %v %v", v.S, err)
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Fatal("bogus severity must fail")
	}
}

func TestRiskCaps(t *testing.T) {
	fs := make([]Finding, 10)
	for i := range fs {
		fs[i].Severity = Critical
	}
	if Risk(fs) != 100 || Risk(nil) != 0 {
		t.Fatal("risk must be within 0-100")
	}
}

func TestRulesHaveTechniques(t *testing.T) {
	for _, r := range Rules() {
		if r.Technique.ID == "" {
			t.Errorf("rule %s has no technique", r.Name)
		}
	}
}
