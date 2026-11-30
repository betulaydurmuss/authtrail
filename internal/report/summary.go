// Package report aggregates events and findings into a summary and
// renders it as a table, JSON or Markdown.
package report

import (
	"sort"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/attack"
	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
)

// Summary is the aggregate view of one analysis.
type Summary struct {
	Generated     time.Time      `json:"generated"`
	Lines         int            `json:"lines"`
	Events        int            `json:"events"`
	From          time.Time      `json:"from"`
	To            time.Time      `json:"to"`
	Failed        int            `json:"failed"`
	Accepted      int            `json:"accepted"`
	Invalid       int            `json:"invalid"`
	Sudo          int            `json:"sudo"`
	UniqueSources int            `json:"unique_sources"`
	UniqueUsers   int            `json:"unique_users"`
	Findings      int            `json:"findings"`
	BySeverity    map[string]int `json:"by_severity"`
	Risk          int            `json:"risk"`

	// Heatmap counts failures by weekday (Monday first) and hour.
	Heatmap [7][24]int `json:"heatmap"`
	// AcceptedHours counts successful logins by hour of day.
	AcceptedHours [24]int `json:"accepted_hours"`

	Timeline   []Bucket       `json:"timeline"`
	Sources    []SourceStat   `json:"sources"`
	Users      []UserStat     `json:"users"`
	Links      []Link         `json:"links"`
	Techniques []TechniqueHit `json:"techniques"`
}

// Bucket is one slice of the activity timeline.
type Bucket struct {
	Start    time.Time `json:"start"`
	Failed   int       `json:"failed"`
	Accepted int       `json:"accepted"`
	Invalid  int       `json:"invalid"`
}

// SourceStat summarises one remote address.
type SourceStat struct {
	Addr     string    `json:"addr"`
	Failed   int       `json:"failed"`
	Accepted int       `json:"accepted"`
	Invalid  int       `json:"invalid"`
	Users    int       `json:"users"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Severity string    `json:"severity,omitempty"`
	Rules    []string  `json:"rules,omitempty"`
}

// UserStat summarises one targeted account.
type UserStat struct {
	Name     string `json:"name"`
	Failed   int    `json:"failed"`
	Accepted int    `json:"accepted"`
	Sources  int    `json:"sources"`
}

// Link is the traffic between one source and one account.
type Link struct {
	Source   string `json:"source"`
	User     string `json:"user"`
	Failed   int    `json:"failed"`
	Accepted int    `json:"accepted"`
}

// TechniqueHit counts findings per ATT&CK technique.
type TechniqueHit struct {
	attack.Technique
	Count    int    `json:"count"`
	Severity string `json:"severity,omitempty"`
}

// Limits for the ranked lists.
const (
	TopSources = 50
	TopUsers   = 50
	TopLinks   = 120
	buckets    = 48
)

// Build aggregates events and findings. lines is the raw line count the
// events came from.
func Build(events []parse.Event, findings []detect.Finding, lines int, now time.Time) Summary {
	s := Summary{
		Generated:  now,
		Lines:      lines,
		Events:     len(events),
		Findings:   len(findings),
		BySeverity: map[string]int{},
		Risk:       detect.Risk(findings),
	}
	srcs := map[string]*SourceStat{}
	users := map[string]*UserStat{}
	srcUsers := map[string]map[string]bool{}
	userSrcs := map[string]map[string]bool{}
	links := map[[2]string]*Link{}

	for _, e := range events {
		if s.From.IsZero() || e.Time.Before(s.From) {
			s.From = e.Time
		}
		if e.Time.After(s.To) {
			s.To = e.Time
		}
		switch e.Kind {
		case parse.KindFailed:
			s.Failed++
			wd := (int(e.Time.Weekday()) + 6) % 7
			s.Heatmap[wd][e.Time.Hour()]++
		case parse.KindAccepted:
			s.Accepted++
			s.AcceptedHours[e.Time.Hour()]++
		case parse.KindInvalidUser:
			s.Invalid++
		case parse.KindSudo, parse.KindSudoFail:
			s.Sudo++
		}
		if e.Source == "" {
			continue
		}
		st := srcs[e.Source]
		if st == nil {
			st = &SourceStat{Addr: e.Source, First: e.Time}
			srcs[e.Source] = st
			srcUsers[e.Source] = map[string]bool{}
		}
		if e.Time.Before(st.First) {
			st.First = e.Time
		}
		if e.Time.After(st.Last) {
			st.Last = e.Time
		}
		switch e.Kind {
		case parse.KindFailed:
			st.Failed++
		case parse.KindAccepted:
			st.Accepted++
		case parse.KindInvalidUser:
			st.Invalid++
		}
		if e.User == "" || (e.Kind != parse.KindFailed && e.Kind != parse.KindAccepted) {
			continue
		}
		srcUsers[e.Source][e.User] = true
		u := users[e.User]
		if u == nil {
			u = &UserStat{Name: e.User}
			users[e.User] = u
			userSrcs[e.User] = map[string]bool{}
		}
		userSrcs[e.User][e.Source] = true
		l := links[[2]string{e.Source, e.User}]
		if l == nil {
			l = &Link{Source: e.Source, User: e.User}
			links[[2]string{e.Source, e.User}] = l
		}
		if e.Kind == parse.KindFailed {
			u.Failed++
			l.Failed++
		} else {
			u.Accepted++
			l.Accepted++
		}
	}

	hits := map[string]*TechniqueHit{}
	for _, f := range findings {
		s.BySeverity[f.Severity.String()]++
		h := hits[f.Technique.ID]
		if h == nil {
			h = &TechniqueHit{Technique: f.Technique}
			hits[f.Technique.ID] = h
		}
		h.Count++
		h.Severity = maxSeverity(h.Severity, f.Severity)
		for _, addr := range append([]string{f.Source}, f.Sources...) {
			if st := srcs[addr]; st != nil {
				st.Severity = maxSeverity(st.Severity, f.Severity)
				st.Rules = appendUnique(st.Rules, f.Rule)
			}
		}
	}
	for _, t := range attack.All() {
		if h := hits[t.ID]; h != nil {
			s.Techniques = append(s.Techniques, *h)
		} else {
			s.Techniques = append(s.Techniques, TechniqueHit{Technique: t})
		}
	}

	for addr, st := range srcs {
		st.Users = len(srcUsers[addr])
		s.Sources = append(s.Sources, *st)
	}
	sort.Slice(s.Sources, func(i, j int) bool {
		a, b := s.Sources[i], s.Sources[j]
		if ra, rb := rank(a.Severity), rank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Failed+a.Invalid != b.Failed+b.Invalid {
			return a.Failed+a.Invalid > b.Failed+b.Invalid
		}
		return a.Addr < b.Addr
	})
	s.UniqueSources = len(s.Sources)
	s.Sources = s.Sources[:min(len(s.Sources), TopSources)]

	for name, u := range users {
		u.Sources = len(userSrcs[name])
		s.Users = append(s.Users, *u)
	}
	sort.Slice(s.Users, func(i, j int) bool {
		a, b := s.Users[i], s.Users[j]
		if a.Failed+a.Accepted != b.Failed+b.Accepted {
			return a.Failed+a.Accepted > b.Failed+b.Accepted
		}
		return a.Name < b.Name
	})
	s.UniqueUsers = len(s.Users)
	s.Users = s.Users[:min(len(s.Users), TopUsers)]

	for _, l := range links {
		s.Links = append(s.Links, *l)
	}
	sort.Slice(s.Links, func(i, j int) bool {
		a, b := s.Links[i], s.Links[j]
		if a.Failed+a.Accepted != b.Failed+b.Accepted {
			return a.Failed+a.Accepted > b.Failed+b.Accepted
		}
		return a.Source+a.User < b.Source+b.User
	})
	s.Links = s.Links[:min(len(s.Links), TopLinks)]

	s.Timeline = timeline(events, s.From, s.To)
	return s
}

func timeline(events []parse.Event, from, to time.Time) []Bucket {
	if len(events) == 0 {
		return nil
	}
	step := to.Sub(from) / buckets
	for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour} {
		if step <= d {
			step = d
			break
		}
	}
	start := from.Truncate(step)
	n := int(to.Sub(start)/step) + 1
	out := make([]Bucket, n)
	for i := range out {
		out[i].Start = start.Add(time.Duration(i) * step)
	}
	for _, e := range events {
		i := int(e.Time.Sub(start) / step)
		if i < 0 || i >= n {
			continue
		}
		switch e.Kind {
		case parse.KindFailed:
			out[i].Failed++
		case parse.KindAccepted:
			out[i].Accepted++
		case parse.KindInvalidUser:
			out[i].Invalid++
		}
	}
	return out
}

func rank(name string) int {
	if name == "" {
		return -1
	}
	s, _ := detect.ParseSeverity(name)
	return int(s)
}

func maxSeverity(cur string, s detect.Severity) string {
	if rank(cur) >= int(s) {
		return cur
	}
	return s.String()
}

func appendUnique(xs []string, x string) []string {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	return append(xs, x)
}
