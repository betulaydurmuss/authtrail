// Package detect runs authentication heuristics over parsed events and
// emits findings mapped to MITRE ATT&CK techniques.
package detect

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/attack"
	"github.com/betulaydurmuss/authtrail/internal/parse"
)

// Config tunes the heuristics. The zero value is not useful; start from
// Defaults.
type Config struct {
	// Gap closes a burst: events further apart than Gap start a new one.
	Gap time.Duration `json:"gap"`
	// Lookback bounds how far before a successful login failures count.
	Lookback time.Duration `json:"lookback"`

	BruteFailures     int `json:"brute_failures"`
	SprayUsers        int `json:"spray_users"`
	EnumInvalid       int `json:"enum_invalid"`
	DistributedSource int `json:"distributed_sources"`
	FailuresBeforeWin int `json:"failures_before_win"`

	// Accepted logins outside [WorkStart, WorkEnd) local hour are flagged.
	WorkStart int `json:"work_start"`
	WorkEnd   int `json:"work_end"`
}

// Defaults returns the tuning used when nothing else is configured.
func Defaults() Config {
	return Config{
		Gap:               10 * time.Minute,
		Lookback:          time.Hour,
		BruteFailures:     8,
		SprayUsers:        5,
		EnumInvalid:       5,
		DistributedSource: 4,
		FailuresBeforeWin: 5,
		WorkStart:         7,
		WorkEnd:           21,
	}
}

// Finding is one detection.
type Finding struct {
	ID        string           `json:"id"`
	Rule      string           `json:"rule"`
	Title     string           `json:"title"`
	Severity  Severity         `json:"severity"`
	Technique attack.Technique `json:"technique"`
	Source    string           `json:"source,omitempty"`
	Sources   []string         `json:"sources,omitempty"`
	Users     []string         `json:"users,omitempty"`
	Count     int              `json:"count"`
	First     time.Time        `json:"first"`
	Last      time.Time        `json:"last"`
	Summary   string           `json:"summary"`
	Evidence  []string         `json:"evidence"`
}

const maxEvidence = 6

// Rule describes one heuristic for documentation and the panel.
type Rule struct {
	Name      string           `json:"name"`
	Title     string           `json:"title"`
	Technique attack.Technique `json:"technique"`
	Describe  string           `json:"describe"`
}

// Rules lists every heuristic Run applies.
func Rules() []Rule {
	return []Rule{
		{"brute-force", "Password guessing", attack.MustLookup("T1110.001"), "One source fails repeatedly against a small set of accounts inside a burst."},
		{"password-spray", "Password spraying", attack.MustLookup("T1110.003"), "One source tries few passwords each across many accounts inside a burst."},
		{"user-enum", "Account enumeration", attack.MustLookup("T1087.001"), "One source probes many accounts that do not exist."},
		{"distributed", "Distributed guessing", attack.MustLookup("T1110"), "Many sources fail against the same account inside a burst."},
		{"success-after-failures", "Login after failures", attack.MustLookup("T1078"), "A source that was failing finally logs in."},
		{"root-login", "Direct root login", attack.MustLookup("T1078.003"), "An SSH session is accepted for root."},
		{"off-hours", "Off-hours login", attack.MustLookup("T1078"), "An SSH session is accepted outside working hours."},
		{"internal-hop", "Internal SSH hop", attack.MustLookup("T1021.004"), "An account that was just taken over logs in from an internal address."},
		{"sudo-shell", "Sudo to a shell", attack.MustLookup("T1548.003"), "sudo is used to start an interactive shell."},
		{"sudo-denied", "Denied sudo", attack.MustLookup("T1548.003"), "sudo rejects a user for bad passwords or missing rights."},
	}
}

// Run applies every rule and returns findings ordered by severity, then
// first-seen time.
func Run(events []parse.Event, cfg Config) []Finding {
	evs := slices.Clone(events)
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Time.Before(evs[j].Time) })

	var out []Finding
	out = append(out, perSource(evs, cfg)...)
	out = append(out, distributed(evs, cfg)...)
	wins := successAfterFailures(evs, cfg)
	out = append(out, wins...)
	out = append(out, logins(evs, cfg)...)
	out = append(out, internalHop(evs, wins)...)
	out = append(out, sudoRules(evs)...)

	for i := range out {
		out[i].ID = id(out[i])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].First.Before(out[j].First)
	})
	return out
}

// bursts splits time-ordered events wherever the gap exceeds gap.
func bursts(evs []parse.Event, gap time.Duration) [][]parse.Event {
	var out [][]parse.Event
	start := 0
	for i := 1; i <= len(evs); i++ {
		if i == len(evs) || evs[i].Time.Sub(evs[i-1].Time) > gap {
			out = append(out, evs[start:i])
			start = i
		}
	}
	return out
}

func perSource(evs []parse.Event, cfg Config) []Finding {
	failed := map[string][]parse.Event{}
	invalid := map[string][]parse.Event{}
	for _, e := range evs {
		switch e.Kind {
		case parse.KindFailed:
			failed[e.Source] = append(failed[e.Source], e)
		case parse.KindInvalidUser:
			invalid[e.Source] = append(invalid[e.Source], e)
		}
	}
	var out []Finding
	for _, src := range sortedKeys(failed) {
		for _, b := range bursts(failed[src], cfg.Gap) {
			users := distinctUsers(b)
			perUser := float64(len(b)) / float64(len(users))
			switch {
			case len(users) >= cfg.SprayUsers && perUser <= 3:
				sev := High
				out = append(out, newFinding("password-spray", sev, src, users, b,
					fmt.Sprintf("%s tried %d accounts with %.1f attempts each", src, len(users), perUser)))
			case len(b) >= cfg.BruteFailures:
				sev := Medium
				if len(b) >= cfg.BruteFailures*6 || slices.Contains(users, "root") {
					sev = High
				}
				out = append(out, newFinding("brute-force", sev, src, users, b,
					fmt.Sprintf("%s failed %d times against %s", src, len(b), joinUsers(users))))
			}
		}
	}
	for _, src := range sortedKeys(invalid) {
		for _, b := range bursts(invalid[src], cfg.Gap) {
			users := distinctUsers(b)
			if len(users) < cfg.EnumInvalid {
				continue
			}
			sev := Low
			if len(users) >= cfg.EnumInvalid*4 {
				sev = Medium
			}
			out = append(out, newFinding("user-enum", sev, src, users, b,
				fmt.Sprintf("%s probed %d accounts that do not exist", src, len(users))))
		}
	}
	return out
}

func distributed(evs []parse.Event, cfg Config) []Finding {
	byUser := map[string][]parse.Event{}
	for _, e := range evs {
		if e.Kind == parse.KindFailed && e.User != "" {
			byUser[e.User] = append(byUser[e.User], e)
		}
	}
	var out []Finding
	for _, user := range sortedKeys(byUser) {
		for _, b := range bursts(byUser[user], cfg.Gap) {
			srcs := distinctSources(b)
			if len(srcs) < cfg.DistributedSource || len(b) < cfg.BruteFailures {
				continue
			}
			f := newFinding("distributed", Medium, "", []string{user}, b,
				fmt.Sprintf("%d sources failed %d times against %s", len(srcs), len(b), user))
			if len(srcs) >= cfg.DistributedSource*3 {
				f.Severity = High
			}
			f.Sources = srcs
			out = append(out, f)
		}
	}
	return out
}

func successAfterFailures(evs []parse.Event, cfg Config) []Finding {
	var out []Finding
	for i, e := range evs {
		if e.Kind != parse.KindAccepted {
			continue
		}
		var prior []parse.Event
		for j := i - 1; j >= 0 && e.Time.Sub(evs[j].Time) <= cfg.Lookback; j-- {
			if evs[j].Source == e.Source && evs[j].Kind == parse.KindFailed {
				prior = append(prior, evs[j])
			}
		}
		if len(prior) < cfg.FailuresBeforeWin {
			continue
		}
		slices.Reverse(prior)
		prior = append(prior, e)
		f := newFinding("success-after-failures", Critical, e.Source, []string{e.User}, prior,
			fmt.Sprintf("%s logged in as %s after %d failures", e.Source, e.User, len(prior)-1))
		out = append(out, f)
	}
	return out
}

func logins(evs []parse.Event, cfg Config) []Finding {
	var out []Finding
	for _, e := range evs {
		if e.Kind != parse.KindAccepted {
			continue
		}
		one := []parse.Event{e}
		if e.User == "root" {
			out = append(out, newFinding("root-login", High, e.Source, one, one,
				fmt.Sprintf("root logged in from %s with %s", e.Source, e.Method)))
		}
		if h := e.Time.Hour(); h < cfg.WorkStart || h >= cfg.WorkEnd {
			out = append(out, newFinding("off-hours", Low, e.Source, one, one,
				fmt.Sprintf("%s logged in from %s at %s", e.User, e.Source, e.Time.Format("15:04"))))
		}
	}
	return out
}

func internalHop(evs []parse.Event, wins []Finding) []Finding {
	taken := map[string]time.Time{}
	for _, w := range wins {
		u := w.Users[0]
		if t, ok := taken[u]; !ok || w.Last.Before(t) {
			taken[u] = w.Last
		}
	}
	var out []Finding
	for _, e := range evs {
		at, ok := taken[e.User]
		if e.Kind != parse.KindAccepted || !ok || !e.Time.After(at) || !internal(e.Source) {
			continue
		}
		one := []parse.Event{e}
		out = append(out, newFinding("internal-hop", High, e.Source, one, one,
			fmt.Sprintf("%s moved on from %s after the account was taken over", e.User, e.Source)))
	}
	return out
}

var shells = []string{"bash", "sh", "zsh", "dash", "fish", "ksh", "su"}

func sudoRules(evs []parse.Event) []Finding {
	var out []Finding
	for _, e := range evs {
		one := []parse.Event{e}
		switch e.Kind {
		case parse.KindSudo:
			fields := strings.Fields(e.Command)
			if len(fields) == 0 || !slices.Contains(shells, path.Base(fields[0])) {
				continue
			}
			target := e.Target
			if target == "" {
				target = "root"
			}
			out = append(out, newFinding("sudo-shell", Medium, "", one, one,
				fmt.Sprintf("%s opened %s as %s on %s", e.User, e.Command, target, e.Host)))
		case parse.KindSudoFail:
			out = append(out, newFinding("sudo-denied", Medium, "", one, one,
				fmt.Sprintf("sudo refused %s on %s", e.User, e.Host)))
		}
	}
	return out
}

func newFinding(rule string, sev Severity, src string, users any, evs []parse.Event, summary string) Finding {
	var r Rule
	for _, x := range Rules() {
		if x.Name == rule {
			r = x
		}
	}
	f := Finding{
		Rule:      rule,
		Title:     r.Title,
		Severity:  sev,
		Technique: r.Technique,
		Source:    src,
		Count:     len(evs),
		First:     evs[0].Time,
		Last:      evs[len(evs)-1].Time,
		Summary:   summary,
	}
	switch u := users.(type) {
	case []string:
		f.Users = u
	case []parse.Event:
		f.Users = distinctUsers(u)
	}
	for i, e := range evs {
		if i == maxEvidence-1 && len(evs) > maxEvidence {
			e = evs[len(evs)-1]
		} else if i >= maxEvidence {
			break
		}
		f.Evidence = append(f.Evidence, e.Raw)
	}
	return f
}

func id(f Finding) string {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d", f.Rule, f.Source, strings.Join(f.Users, ","), strings.Join(f.Sources, ","), f.First.UnixNano())
	return fmt.Sprintf("%016x", h.Sum64())[:10]
}

func internal(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	return a.IsPrivate() || a.IsLoopback()
}

func distinctUsers(evs []parse.Event) []string {
	return distinct(evs, func(e parse.Event) string { return e.User })
}

func distinctSources(evs []parse.Event) []string {
	return distinct(evs, func(e parse.Event) string { return e.Source })
}

func distinct(evs []parse.Event, key func(parse.Event) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range evs {
		k := key(e)
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func joinUsers(users []string) string {
	if len(users) > 3 {
		return strings.Join(users[:3], ", ") + fmt.Sprintf(" and %d more", len(users)-3)
	}
	return strings.Join(users, ", ")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
