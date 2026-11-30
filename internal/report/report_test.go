package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
)

var t0 = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) // a Monday

func sample() ([]parse.Event, []detect.Finding) {
	var evs []parse.Event
	for i := range 12 {
		evs = append(evs, parse.Event{Time: t0.Add(time.Duration(i) * time.Second), Kind: parse.KindFailed, User: "root", Source: "203.0.113.45", Raw: "f"})
	}
	evs = append(evs,
		parse.Event{Time: t0.Add(time.Minute), Kind: parse.KindAccepted, User: "deploy", Source: "198.51.100.7", Raw: "a"},
		parse.Event{Time: t0.Add(2 * time.Minute), Kind: parse.KindInvalidUser, User: "pi", Source: "192.0.2.10", Raw: "i"},
	)
	return evs, detect.Run(evs, detect.Defaults())
}

func TestBuild(t *testing.T) {
	evs, fs := sample()
	s := Build(evs, fs, 20, t0)
	if s.Failed != 12 || s.Accepted != 1 || s.Invalid != 1 || s.UniqueSources != 3 || s.UniqueUsers != 2 {
		t.Fatalf("counts: %+v", s)
	}
	if s.Heatmap[0][10] != 12 {
		t.Fatalf("heatmap Monday 10:00 = %d", s.Heatmap[0][10])
	}
	if s.Sources[0].Addr != "203.0.113.45" || s.Sources[0].Severity != "high" {
		t.Fatalf("worst source should lead: %+v", s.Sources[0])
	}
	if len(s.Links) != 2 || s.Links[0].Failed != 12 {
		t.Fatalf("links: %+v", s.Links)
	}
	var hit bool
	for _, h := range s.Techniques {
		if h.ID == "T1110.001" && h.Count == 1 {
			hit = true
		}
	}
	if !hit || s.BySeverity["high"] != 1 {
		t.Fatalf("technique hits: %+v", s.Techniques)
	}
	total := 0
	for _, b := range s.Timeline {
		total += b.Failed + b.Accepted
	}
	if total != 13 {
		t.Fatalf("timeline total = %d", total)
	}
}

func TestBuildEmpty(t *testing.T) {
	s := Build(nil, nil, 0, t0)
	if s.Events != 0 || s.Timeline != nil || len(s.Techniques) == 0 {
		t.Fatalf("empty: %+v", s)
	}
}

func TestRenderFormats(t *testing.T) {
	evs, fs := sample()
	s := Build(evs, fs, 20, t0)
	for _, format := range Formats {
		var buf bytes.Buffer
		if err := Render(&buf, format, s, fs); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(buf.String(), "203.0.113.45") {
			t.Errorf("%s output lacks the source:\n%s", format, buf.String())
		}
	}
	var buf bytes.Buffer
	_ = Render(&buf, "json", s, fs)
	var back struct {
		Findings []detect.Finding `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || len(back.Findings) != len(fs) {
		t.Fatalf("json round trip: %v", err)
	}
	if err := Render(&buf, "yaml", s, fs); err == nil {
		t.Fatal("unknown format must fail")
	}
}

func TestRenderNoFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, "json", Build(nil, nil, 0, t0), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Fatalf("findings must encode as an empty list:\n%s", buf.String())
	}
}
