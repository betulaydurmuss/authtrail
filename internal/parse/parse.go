// Package parse turns sshd and sudo lines from auth.log, secure or a
// short-format journal export into typed authentication events.
package parse

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Kind classifies an authentication event.
type Kind string

// Event kinds recognised by the parser.
const (
	KindFailed       Kind = "failed"
	KindAccepted     Kind = "accepted"
	KindInvalidUser  Kind = "invalid_user"
	KindMaxAttempts  Kind = "max_attempts"
	KindPreauthClose Kind = "preauth_close"
	KindSudo         Kind = "sudo"
	KindSudoFail     Kind = "sudo_fail"
)

// Event is one authentication-relevant log line.
type Event struct {
	Time    time.Time `json:"time"`
	Host    string    `json:"host"`
	Program string    `json:"program"`
	PID     int       `json:"pid,omitempty"`
	Kind    Kind      `json:"kind"`
	User    string    `json:"user,omitempty"`
	Invalid bool      `json:"invalid,omitempty"`
	Source  string    `json:"source,omitempty"`
	Port    int       `json:"port,omitempty"`
	Method  string    `json:"method,omitempty"`
	Target  string    `json:"target,omitempty"`
	Command string    `json:"command,omitempty"`
	Raw     string    `json:"raw"`
}

// Stats counts what a parse run saw.
type Stats struct {
	Lines   int `json:"lines"`
	Matched int `json:"matched"`
	Skipped int `json:"skipped"`
}

var (
	reFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S*) from (\S+) port (\d+)`)
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	reInvalid  = regexp.MustCompile(`^Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	reMax      = regexp.MustCompile(`^error: maximum authentication attempts exceeded for (invalid user )?(\S*) from (\S+) port (\d+)`)
	reClosed   = regexp.MustCompile(`^Connection closed by (?:authenticating user (\S+) |invalid user (\S*) )?(\S+) port (\d+) \[preauth\]`)
	reTag      = regexp.MustCompile(`^([\w.\-/]+)(?:\[(\d+)\])?:$`)
)

const classicLayout = "Jan _2 15:04:05"

// Parser converts lines into events. Classic syslog timestamps carry no
// year, so the parser assumes Year and rolls it forward when the month
// wraps from December to January.
type Parser struct {
	Year int
	Loc  *time.Location

	lastMonth time.Month
}

// New returns a parser that dates classic syslog lines in year.
// A zero year means the current year.
func New(year int) *Parser {
	if year == 0 {
		year = time.Now().Year()
	}
	return &Parser{Year: year, Loc: time.Local}
}

// Line parses a single line. It reports false when the line is not an
// authentication event the parser understands.
func (p *Parser) Line(line string) (Event, bool) {
	line = strings.TrimRight(line, "\r\n")
	ts, rest, ok := p.timestamp(line)
	if !ok {
		return Event{}, false
	}
	host, rest, ok := cut(rest)
	if !ok {
		return Event{}, false
	}
	tag, msg, ok := cut(rest)
	if !ok {
		return Event{}, false
	}
	m := reTag.FindStringSubmatch(tag)
	if m == nil {
		return Event{}, false
	}
	ev := Event{Time: ts, Host: host, Program: m[1], Raw: line}
	if m[2] != "" {
		ev.PID, _ = strconv.Atoi(m[2])
	}
	switch base(ev.Program) {
	case "sshd", "sshd-session":
		ok = sshd(&ev, msg)
	case "sudo":
		ok = sudo(&ev, msg)
	default:
		ok = false
	}
	return ev, ok
}

// All parses every line of r and returns the recognised events.
func (p *Parser) All(r io.Reader) ([]Event, Stats, error) {
	var (
		out []Event
		st  Stats
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		st.Lines++
		ev, ok := p.Line(sc.Text())
		if !ok {
			st.Skipped++
			continue
		}
		st.Matched++
		out = append(out, ev)
	}
	return out, st, sc.Err()
}

func (p *Parser) timestamp(line string) (time.Time, string, bool) {
	// High-precision rsyslog / journalctl -o short-iso.
	if first, rest, ok := cut(line); ok && len(first) >= 19 && first[4] == '-' && first[10] == 'T' {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700"} {
			if t, err := time.Parse(layout, first); err == nil {
				return t, rest, true
			}
		}
		return time.Time{}, "", false
	}
	if len(line) < len(classicLayout)+1 {
		return time.Time{}, "", false
	}
	t, err := time.ParseInLocation(classicLayout, line[:len(classicLayout)], p.location())
	if err != nil {
		return time.Time{}, "", false
	}
	if p.lastMonth == time.December && t.Month() == time.January {
		p.Year++
	}
	p.lastMonth = t.Month()
	t = time.Date(p.Year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, p.location())
	return t, strings.TrimLeft(line[len(classicLayout):], " "), true
}

func (p *Parser) location() *time.Location {
	if p.Loc == nil {
		return time.Local
	}
	return p.Loc
}

func sshd(ev *Event, msg string) bool {
	if m := reFailed.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.Method, ev.Invalid, ev.User, ev.Source = KindFailed, m[1], m[2] != "", m[3], m[4]
		ev.Port, _ = strconv.Atoi(m[5])
		return true
	}
	if m := reAccepted.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.Method, ev.User, ev.Source = KindAccepted, m[1], m[2], m[3]
		ev.Port, _ = strconv.Atoi(m[4])
		return true
	}
	if m := reInvalid.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.Invalid, ev.User, ev.Source = KindInvalidUser, true, m[1], m[2]
		if m[3] != "" {
			ev.Port, _ = strconv.Atoi(m[3])
		}
		return true
	}
	if m := reMax.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.Invalid, ev.User, ev.Source = KindMaxAttempts, m[1] != "", m[2], m[3]
		ev.Port, _ = strconv.Atoi(m[4])
		return true
	}
	if m := reClosed.FindStringSubmatch(msg); m != nil {
		ev.Kind, ev.Source = KindPreauthClose, m[3]
		switch {
		case m[1] != "":
			ev.User = m[1]
		case m[2] != "":
			ev.User, ev.Invalid = m[2], true
		}
		ev.Port, _ = strconv.Atoi(m[4])
		return true
	}
	return false
}

// sudo lines look like:
//
//	alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash
//	bob : 3 incorrect password attempts ; TTY=pts/1 ; ... ; COMMAND=/usr/bin/id
func sudo(ev *Event, msg string) bool {
	user, rest, ok := strings.Cut(strings.TrimSpace(msg), " : ")
	if !ok || user == "" {
		return false
	}
	ev.User, ev.Kind = user, KindSudo
	seen := false
	for _, f := range strings.Split(rest, " ; ") {
		switch {
		case strings.HasPrefix(f, "USER="):
			ev.Target = strings.TrimPrefix(f, "USER=")
		case strings.HasPrefix(f, "COMMAND="):
			ev.Command = strings.TrimPrefix(f, "COMMAND=")
			seen = true
		case strings.Contains(f, "incorrect password attempt"), strings.Contains(f, "NOT in sudoers"):
			ev.Kind = KindSudoFail
		}
	}
	return seen
}

func cut(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " ")
	i := strings.IndexByte(s, ' ')
	if i <= 0 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

func base(prog string) string {
	if i := strings.LastIndexByte(prog, '/'); i >= 0 {
		return prog[i+1:]
	}
	return prog
}
