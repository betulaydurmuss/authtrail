package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
	"github.com/betulaydurmuss/authtrail/internal/store"
)

func lines(n int, src string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("Nov 30 10:00:%02d h sshd[1]: Failed password for root from %s port %d ssh2", i, src, 40000+i)
	}
	return out
}

func newServer(t *testing.T, token string) (*httptest.Server, *store.Store) {
	t.Helper()
	p := parse.New(2026)
	p.Loc = time.UTC
	st := store.New(p, detect.Defaults())
	st.Ingest(lines(10, "203.0.113.45")...)
	ts := httptest.NewServer(New(Options{Store: st, Token: token, Heartbeat: 20 * time.Millisecond, Meta: Meta{Version: "test"}}))
	t.Cleanup(ts.Close)
	return ts, st
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil && res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func TestAPI(t *testing.T) {
	ts, _ := newServer(t, "")
	var sum struct {
		Failed int `json:"failed"`
	}
	if res := get(t, ts.URL+"/api/summary", &sum); res.StatusCode != 200 || sum.Failed != 10 {
		t.Fatalf("summary: %d %+v", res.StatusCode, sum)
	}
	if got := get(t, ts.URL+"/api/summary", nil).Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") {
		t.Fatalf("csp: %q", got)
	}

	var fs []detect.Finding
	get(t, ts.URL+"/api/findings?severity=high", &fs)
	if len(fs) != 1 {
		t.Fatalf("findings: %+v", fs)
	}
	var detail struct {
		ID      string        `json:"id"`
		URL     string        `json:"technique_url"`
		Related []parse.Event `json:"related"`
	}
	get(t, ts.URL+"/api/findings/"+fs[0].ID, &detail)
	if detail.ID != fs[0].ID || len(detail.Related) != 10 || !strings.HasPrefix(detail.URL, "https://attack.mitre.org/") {
		t.Fatalf("detail: %+v", detail)
	}
	if res := get(t, ts.URL+"/api/findings/nope", nil); res.StatusCode != 404 {
		t.Fatalf("missing finding: %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/findings?severity=loud", nil); res.StatusCode != 400 {
		t.Fatalf("bad severity: %d", res.StatusCode)
	}

	var evs []parse.Event
	get(t, ts.URL+"/api/events?limit=3", &evs)
	if len(evs) != 3 {
		t.Fatalf("events: %d", len(evs))
	}
	var rules struct {
		Rules []detect.Rule `json:"rules"`
	}
	get(t, ts.URL+"/api/rules", &rules)
	if len(rules.Rules) != len(detect.Rules()) {
		t.Fatalf("rules: %d", len(rules.Rules))
	}
}

func TestTokenGuard(t *testing.T) {
	ts, _ := newServer(t, "s3cret")
	if res := get(t, ts.URL+"/api/summary", nil); res.StatusCode != 401 {
		t.Fatalf("no token: %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/summary?token=wrong", nil); res.StatusCode != 401 {
		t.Fatalf("wrong token: %d", res.StatusCode)
	}
	if res := get(t, ts.URL+"/api/summary?token=s3cret", nil); res.StatusCode != 200 {
		t.Fatalf("query token: %d", res.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/summary", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("bearer: %v %v", res, err)
	}
	_ = res.Body.Close()
	if res := get(t, ts.URL+"/healthz", nil); res.StatusCode != 200 {
		t.Fatalf("healthz must stay open: %d", res.StatusCode)
	}
}

func TestUIServed(t *testing.T) {
	ts, _ := newServer(t, "")
	res := get(t, ts.URL+"/", nil)
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("ui: %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	for _, f := range []string{"/app.js", "/styles.css", "/favicon.svg"} {
		if res := get(t, ts.URL+f, nil); res.StatusCode != 200 {
			t.Errorf("%s: %d", f, res.StatusCode)
		}
	}
}

func TestStream(t *testing.T) {
	ts, st := newServer(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if ct := res.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	sc := bufio.NewScanner(res.Body)
	want := []string{"event: hello", "event: update"}
	sent := false
	for sc.Scan() && len(want) > 0 {
		line := sc.Text()
		if line == want[0] {
			want = want[1:]
			if !sent {
				sent = true
				st.Ingest(lines(1, "192.0.2.9")...)
			}
		}
	}
	if len(want) > 0 {
		t.Fatalf("stream ended before %v (err %v)", want, sc.Err())
	}
}
