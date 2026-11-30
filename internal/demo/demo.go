// Package demo writes a synthetic auth.log with a known set of attacks so
// the tool can be shown without touching a real system. Every public
// address is drawn from the RFC 5737 documentation ranges.
package demo

import (
	"fmt"
	"io"
	"math/rand/v2"
	"sort"
	"time"
)

const host = "bastion-01"

// Address pools. 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 are
// reserved for documentation; 10.0.4.0/24 stands in for the inside.
var (
	staff     = []string{"198.51.100.7", "198.51.100.12", "198.51.100.20", "198.51.100.31"}
	accounts  = []string{"alice", "deploy", "ci", "backup"}
	guessable = []string{"root", "admin", "ubuntu", "user", "test", "oracle", "postgres", "git", "pi", "ftp", "guest", "support"}
	sprayList = []string{"alice", "bob", "carol", "deploy", "ci", "backup", "www", "mysql", "nagios", "jenkins",
		"ansible", "devops", "hadoop", "elastic", "kafka", "redis", "minecraft", "steam", "tomcat", "zabbix", "docker", "student", "teamspeak", "vagrant"}
)

type line struct {
	at  time.Time
	msg string
	pid int
	tag string
}

// Generator builds the scripted history and the live trickle.
type Generator struct {
	rng      *rand.Rand
	campaign campaign
}

type campaign struct {
	src  string
	user string
	left int
}

// New returns a generator. The same seed gives the same log.
func New(seed uint64) *Generator {
	return &Generator{rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} // #nosec G404 -- synthetic demo data, not security material
}

// History writes the scripted week that ends at end.
func (g *Generator) History(w io.Writer, end time.Time) error {
	end = end.Truncate(time.Second)
	day0 := time.Date(end.Year(), end.Month(), end.Day(), 0, 0, 0, 0, end.Location()).AddDate(0, 0, -6)
	at := func(day, h, m int) time.Time {
		return day0.AddDate(0, 0, day).Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	}
	var ls []line

	// Ordinary staff traffic and internet background noise.
	for d := range 7 {
		for i := range 6 + g.rng.IntN(5) {
			u := g.rng.IntN(len(accounts))
			t := at(d, 8+g.rng.IntN(10), g.rng.IntN(60))
			if i%5 == 0 {
				ls = append(ls, g.failed(t.Add(-20*time.Second), accounts[u], staff[u], false))
			}
			ls = append(ls, g.accepted(t, accounts[u], staff[u], "publickey"))
		}
		for range 18 + g.rng.IntN(14) {
			src := fmt.Sprintf("%s.%d", pick(g.rng, []string{"203.0.113", "192.0.2"}), 2+g.rng.IntN(250))
			t := at(d, g.rng.IntN(24), g.rng.IntN(60))
			for k := range 1 + g.rng.IntN(4) {
				u := pick(g.rng, guessable)
				ts := t.Add(time.Duration(k*(3+g.rng.IntN(9))) * time.Second)
				ls = append(ls, g.probe(ts, u, src)...)
			}
		}
	}

	// Day 1: a key-based root login from an admin workstation.
	ls = append(ls, g.accepted(at(0, 9, 15), "root", staff[3], "publickey"))

	// Day 2, 02:04: sustained root guessing.
	for i := range 96 {
		ls = append(ls, g.failed(at(1, 2, 4).Add(time.Duration(i*11)*time.Second), "root", "203.0.113.45", false))
	}

	// Day 3: account enumeration.
	for i := range 30 {
		ls = append(ls, g.probe(at(2, 16, 40).Add(time.Duration(i*7)*time.Second), sprayList[i%len(sprayList)]+"x", "192.0.2.10")...)
	}

	// Day 4, 14:00: password spraying across many accounts.
	for i, u := range sprayList {
		ls = append(ls, g.failed(at(3, 14, 0).Add(time.Duration(i*17)*time.Second), u, "203.0.113.77", false))
	}

	// Day 5, 18:10: distributed guessing against admin.
	for i := range 48 {
		src := fmt.Sprintf("203.0.113.%d", 100+i%16)
		ls = append(ls, g.failed(at(4, 18, 10).Add(time.Duration(i*13)*time.Second), "admin", src, false))
	}
	ls = append(ls, g.sudo(at(4, 11, 3), "bob", "root", "/usr/bin/systemctl restart nginx", true))

	// Day 6, 23:31: the root guesser returns, wins on deploy and pivots.
	t := at(5, 23, 31)
	for i := range 14 {
		ls = append(ls, g.failed(t.Add(time.Duration(i*9)*time.Second), "deploy", "203.0.113.45", false))
	}
	ls = append(ls, g.accepted(t.Add(140*time.Second), "deploy", "203.0.113.45", "password"))
	ls = append(ls, g.accepted(t.Add(9*time.Minute), "deploy", "10.0.4.12", "password"))
	ls = append(ls, g.sudo(t.Add(11*time.Minute), "deploy", "root", "/bin/bash", false))

	// Day 7: routine admin sudo.
	ls = append(ls, g.sudo(at(6, 10, 2), "alice", "root", "/usr/bin/apt-get upgrade", false))

	var kept []line
	for _, l := range ls {
		if !l.at.After(end) {
			kept = append(kept, l)
		}
	}
	return write(w, kept)
}

// Live returns the next few lines of background traffic at now. Every so
// often a short guessing campaign starts and runs over the next calls.
func (g *Generator) Live(now time.Time) []string {
	now = now.Truncate(time.Second)
	var ls []line
	if g.campaign.left == 0 && g.rng.IntN(40) == 0 {
		g.campaign = campaign{
			src:  fmt.Sprintf("203.0.113.%d", 2+g.rng.IntN(250)),
			user: pick(g.rng, []string{"root", "admin", "ubuntu"}),
			left: 10 + g.rng.IntN(10),
		}
	}
	if g.campaign.left > 0 {
		g.campaign.left--
		ls = append(ls, g.failed(now, g.campaign.user, g.campaign.src, false))
	}
	switch r := g.rng.IntN(100); {
	case r < 55:
		src := fmt.Sprintf("%s.%d", pick(g.rng, []string{"203.0.113", "192.0.2"}), 2+g.rng.IntN(250))
		ls = append(ls, g.probe(now, pick(g.rng, guessable), src)...)
	case r < 63:
		u := g.rng.IntN(len(accounts))
		ls = append(ls, g.accepted(now, accounts[u], staff[u], "publickey"))
	case r < 65:
		ls = append(ls, g.sudo(now, "alice", "root", "/usr/bin/journalctl -u ssh", false))
	}
	out := make([]string, 0, len(ls))
	for _, l := range ls {
		out = append(out, l.String())
	}
	return out
}

func (l line) String() string {
	return fmt.Sprintf("%s %s %s[%d]: %s", l.at.Format(time.Stamp), host, l.tag, l.pid, l.msg)
}

func write(w io.Writer, ls []line) error {
	sort.SliceStable(ls, func(i, j int) bool { return ls[i].at.Before(ls[j].at) })
	for _, l := range ls {
		if _, err := fmt.Fprintln(w, l.String()); err != nil {
			return err
		}
	}
	return nil
}

func (g *Generator) pid() int { return 1000 + g.rng.IntN(60000) }

func (g *Generator) port() int { return 32768 + g.rng.IntN(28000) }

func (g *Generator) failed(t time.Time, user, src string, invalid bool) line {
	pre := ""
	if invalid {
		pre = "invalid user "
	}
	return line{t, fmt.Sprintf("Failed password for %s%s from %s port %d ssh2", pre, user, src, g.port()), g.pid(), "sshd"}
}

func (g *Generator) accepted(t time.Time, user, src, method string) line {
	return line{t, fmt.Sprintf("Accepted %s for %s from %s port %d ssh2", method, user, src, g.port()), g.pid(), "sshd"}
}

// probe is a guess against a name that may not exist: real accounts get a
// plain failure, unknown ones the invalid-user pair sshd writes.
func (g *Generator) probe(t time.Time, user, src string) []line {
	if user == "root" || user == "admin" {
		return []line{g.failed(t, user, src, false)}
	}
	port := g.port()
	pid := g.pid()
	return []line{
		{t, fmt.Sprintf("Invalid user %s from %s port %d", user, src, port), pid, "sshd"},
		{t.Add(2 * time.Second), fmt.Sprintf("Failed password for invalid user %s from %s port %d ssh2", user, src, port), pid, "sshd"},
	}
}

func (g *Generator) sudo(t time.Time, user, target, cmd string, denied bool) line {
	msg := fmt.Sprintf("%8s : TTY=pts/%d ; PWD=/home/%s ; USER=%s ; COMMAND=%s", user, g.rng.IntN(4), user, target, cmd)
	if denied {
		msg = fmt.Sprintf("%8s : 3 incorrect password attempts ; TTY=pts/%d ; PWD=/home/%s ; USER=%s ; COMMAND=%s", user, g.rng.IntN(4), user, target, cmd)
	}
	return line{t, msg, g.pid(), "sudo"}
}

func pick(r *rand.Rand, xs []string) string { return xs[r.IntN(len(xs))] }
