// Package store keeps the events the panel serves, re-runs detection as
// lines arrive and fans updates out to subscribers.
package store

import (
	"io"
	"sync"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
	"github.com/betulaydurmuss/authtrail/internal/report"
)

// DefaultMax bounds how many events the store keeps.
const DefaultMax = 200_000

// Update is pushed to subscribers after every ingest that matched.
type Update struct {
	Events   []parse.Event    `json:"events"`
	New      []detect.Finding `json:"new_findings"`
	Findings int              `json:"findings"`
	Risk     int              `json:"risk"`
}

// Filter narrows Events.
type Filter struct {
	Source string
	User   string
	Kind   parse.Kind
	Limit  int
}

// Store is safe for concurrent use.
type Store struct {
	mu       sync.RWMutex
	parser   *parse.Parser
	cfg      detect.Config
	max      int
	events   []parse.Event
	lines    int
	findings []detect.Finding
	seen     map[string]bool
	summary  report.Summary
	subs     map[chan Update]struct{}
	now      func() time.Time
}

// New returns an empty store.
func New(p *parse.Parser, cfg detect.Config) *Store {
	s := &Store{
		parser: p,
		cfg:    cfg,
		max:    DefaultMax,
		seen:   map[string]bool{},
		subs:   map[chan Update]struct{}{},
		now:    time.Now,
	}
	s.summary = report.Build(nil, nil, 0, s.now())
	return s
}

// Load parses everything in r without notifying subscribers.
func (s *Store) Load(r io.Reader) (parse.Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	evs, st, err := s.parser.All(r)
	s.lines += st.Lines
	s.append(evs)
	s.recompute()
	return st, err
}

// Ingest parses lines, updates findings and notifies subscribers. It
// returns how many lines were authentication events.
func (s *Store) Ingest(lines ...string) int {
	s.mu.Lock()
	var evs []parse.Event
	for _, l := range lines {
		s.lines++
		if ev, ok := s.parser.Line(l); ok {
			evs = append(evs, ev)
		}
	}
	if len(evs) == 0 {
		s.mu.Unlock()
		return 0
	}
	s.append(evs)
	fresh := s.recompute()
	u := Update{Events: evs, New: fresh, Findings: len(s.findings), Risk: s.summary.Risk}
	s.mu.Unlock()

	// Send under the read lock so an unsubscribe cannot close a channel
	// mid-send.
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- u:
		default: // a slow client misses an update rather than stalling ingest
		}
	}
	return len(evs)
}

// Subscribe returns a channel of updates and a function that ends the
// subscription.
func (s *Store) Subscribe() (<-chan Update, func()) {
	ch := make(chan Update, 64)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

// Snapshot returns the current summary and findings.
func (s *Store) Snapshot() (report.Summary, []detect.Finding) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summary, s.findings
}

// Finding looks a finding up by ID.
func (s *Store) Finding(id string) (detect.Finding, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, f := range s.findings {
		if f.ID == id {
			return f, true
		}
	}
	return detect.Finding{}, false
}

// Events returns matching events, newest first.
func (s *Store) Events(f Filter) []parse.Event {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]parse.Event, 0, min(f.Limit, len(s.events)))
	for i := len(s.events) - 1; i >= 0 && len(out) < f.Limit; i-- {
		e := s.events[i]
		if (f.Source == "" || e.Source == f.Source) && (f.User == "" || e.User == f.User) && (f.Kind == "" || e.Kind == f.Kind) {
			out = append(out, e)
		}
	}
	return out
}

func (s *Store) append(evs []parse.Event) {
	s.events = append(s.events, evs...)
	if over := len(s.events) - s.max; over > 0 {
		s.events = append(s.events[:0:0], s.events[over:]...)
	}
}

// recompute must run with the write lock held. It returns findings that
// were not present before.
func (s *Store) recompute() []detect.Finding {
	s.findings = detect.Run(s.events, s.cfg)
	s.summary = report.Build(s.events, s.findings, s.lines, s.now())
	var fresh []detect.Finding
	for _, f := range s.findings {
		if !s.seen[f.ID] {
			s.seen[f.ID] = true
			fresh = append(fresh, f)
		}
	}
	return fresh
}
