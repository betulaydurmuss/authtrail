package store

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
)

func newStore() *Store {
	p := parse.New(2026)
	p.Loc = time.UTC
	return New(p, detect.Defaults())
}

func failures(n int, src string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("Nov 30 10:00:%02d h sshd[1]: Failed password for root from %s port %d ssh2", i, src, 40000+i)
	}
	return out
}

func TestLoadAndSnapshot(t *testing.T) {
	s := newStore()
	st, err := s.Load(strings.NewReader(strings.Join(failures(10, "203.0.113.45"), "\n") + "\nnoise\n"))
	if err != nil || st.Matched != 10 || st.Skipped != 1 {
		t.Fatalf("load: %+v %v", st, err)
	}
	sum, fs := s.Snapshot()
	if sum.Failed != 10 || sum.Lines != 11 || len(fs) != 1 {
		t.Fatalf("snapshot: %+v %d", sum, len(fs))
	}
	if _, ok := s.Finding(fs[0].ID); !ok {
		t.Fatal("finding lookup by id failed")
	}
}

func TestIngestNotifiesWithNewFindings(t *testing.T) {
	s := newStore()
	ch, cancel := s.Subscribe()
	defer cancel()

	if n := s.Ingest("not a log line"); n != 0 {
		t.Fatalf("noise matched %d", n)
	}
	s.Ingest(failures(10, "203.0.113.45")...)
	u := <-ch
	if len(u.Events) != 10 || len(u.New) != 1 || u.Findings != 1 || u.Risk == 0 {
		t.Fatalf("update: %+v", u)
	}
	s.Ingest("Nov 30 10:00:20 h sshd[1]: Accepted publickey for alice from 198.51.100.7 port 1 ssh2")
	if u := <-ch; len(u.New) != 0 {
		t.Fatalf("existing findings must not be reported as new: %+v", u.New)
	}
}

func TestEventsFilterNewestFirst(t *testing.T) {
	s := newStore()
	s.Ingest(failures(5, "203.0.113.45")...)
	s.Ingest(failures(3, "192.0.2.10")...)
	evs := s.Events(Filter{Source: "203.0.113.45", Limit: 2})
	if len(evs) != 2 || evs[0].Port != 40004 || evs[1].Port != 40003 {
		t.Fatalf("filter: %+v", evs)
	}
	if n := len(s.Events(Filter{Kind: parse.KindAccepted})); n != 0 {
		t.Fatalf("kind filter: %d", n)
	}
}

func TestMaxBound(t *testing.T) {
	s := newStore()
	s.max = 4
	s.Ingest(failures(10, "203.0.113.45")...)
	if evs := s.Events(Filter{Limit: 100}); len(evs) != 4 || evs[3].Port != 40006 {
		t.Fatalf("bound: %+v", evs)
	}
}

func TestUnsubscribeIsIdempotent(t *testing.T) {
	s := newStore()
	_, cancel := s.Subscribe()
	cancel()
	cancel()
	s.Ingest(failures(1, "192.0.2.1")...)
}
