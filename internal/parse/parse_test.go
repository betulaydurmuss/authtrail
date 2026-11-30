package parse

import (
	"strings"
	"testing"
	"time"
)

func newUTC(year int) *Parser {
	p := New(year)
	p.Loc = time.UTC
	return p
}

func TestLineKinds(t *testing.T) {
	cases := []struct {
		line   string
		kind   Kind
		user   string
		source string
		port   int
		inval  bool
	}{
		{"Nov 30 10:22:01 web1 sshd[811]: Failed password for root from 203.0.113.45 port 52211 ssh2", KindFailed, "root", "203.0.113.45", 52211, false},
		{"Nov 30 10:22:02 web1 sshd[811]: Failed password for invalid user oracle from 203.0.113.45 port 52212 ssh2", KindFailed, "oracle", "203.0.113.45", 52212, true},
		{"Nov 30 10:22:03 web1 sshd[812]: Accepted publickey for deploy from 198.51.100.7 port 40100 ssh2: ED25519 SHA256:abc", KindAccepted, "deploy", "198.51.100.7", 40100, false},
		{"Nov 30 10:22:04 web1 sshd[813]: Invalid user test from 192.0.2.10 port 6000", KindInvalidUser, "test", "192.0.2.10", 6000, true},
		{"Nov 30 10:22:05 web1 sshd[814]: error: maximum authentication attempts exceeded for root from 203.0.113.45 port 52219 ssh2 [preauth]", KindMaxAttempts, "root", "203.0.113.45", 52219, false},
		{"Nov 30 10:22:06 web1 sshd[815]: Connection closed by authenticating user admin 203.0.113.9 port 4022 [preauth]", KindPreauthClose, "admin", "203.0.113.9", 4022, false},
		{"Nov 30 10:22:07 web1 sshd[815]: Connection closed by invalid user pi 203.0.113.9 port 4023 [preauth]", KindPreauthClose, "pi", "203.0.113.9", 4023, true},
		{"Nov 30 10:22:08 web1 sshd[816]: Failed password for root from 2001:db8::5 port 22 ssh2", KindFailed, "root", "2001:db8::5", 22, false},
	}
	for _, c := range cases {
		ev, ok := newUTC(2026).Line(c.line)
		if !ok {
			t.Fatalf("not parsed: %q", c.line)
		}
		if ev.Kind != c.kind || ev.User != c.user || ev.Source != c.source || ev.Port != c.port || ev.Invalid != c.inval {
			t.Errorf("%q\n got %+v", c.line, ev)
		}
		if ev.Host != "web1" || ev.Program != "sshd" || ev.PID == 0 {
			t.Errorf("header fields wrong: %+v", ev)
		}
	}
}

func TestSudo(t *testing.T) {
	p := newUTC(2026)
	ev, ok := p.Line("Nov 30 11:00:00 web1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash")
	if !ok || ev.Kind != KindSudo || ev.User != "alice" || ev.Target != "root" || ev.Command != "/bin/bash" {
		t.Fatalf("sudo: %+v ok=%v", ev, ok)
	}
	ev, ok = p.Line("Nov 30 11:01:00 web1 sudo:      bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id")
	if !ok || ev.Kind != KindSudoFail || ev.User != "bob" {
		t.Fatalf("sudo fail: %+v ok=%v", ev, ok)
	}
	if _, ok := p.Line("Nov 30 11:02:00 web1 sudo: pam_unix(sudo:session): session opened for user root"); ok {
		t.Fatal("pam session line should be skipped")
	}
}

func TestISOTimestamp(t *testing.T) {
	ev, ok := New(0).Line("2026-11-30T10:22:01.123456+03:00 web1 sshd[811]: Failed password for root from 203.0.113.45 port 52211 ssh2")
	if !ok {
		t.Fatal("iso line not parsed")
	}
	want := time.Date(2026, 11, 30, 7, 22, 1, 123456000, time.UTC)
	if !ev.Time.Equal(want) {
		t.Fatalf("time = %v, want %v", ev.Time, want)
	}
}

func TestYearRollover(t *testing.T) {
	p := newUTC(2025)
	a, _ := p.Line("Dec 31 23:59:59 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")
	b, _ := p.Line("Jan  1 00:00:01 h sshd[1]: Failed password for root from 192.0.2.1 port 2 ssh2")
	if a.Time.Year() != 2025 || b.Time.Year() != 2026 {
		t.Fatalf("rollover: %v then %v", a.Time, b.Time)
	}
	if !b.Time.After(a.Time) {
		t.Fatal("rolled timestamp must be later")
	}
}

func TestAllSkipsNoise(t *testing.T) {
	in := strings.Join([]string{
		"Nov 30 10:00:00 h sshd[1]: Server listening on 0.0.0.0 port 22.",
		"Nov 30 10:00:01 h CRON[2]: pam_unix(cron:session): session opened for user root",
		"Nov 30 10:00:02 h sshd[3]: Failed password for root from 192.0.2.1 port 1 ssh2",
		"garbage",
		"",
	}, "\n")
	evs, st, err := newUTC(2026).All(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || st.Lines != 4 || st.Matched != 1 || st.Skipped != 3 {
		t.Fatalf("events=%d stats=%+v", len(evs), st)
	}
}
