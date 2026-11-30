// Package server hosts the panel: a JSON API, a server-sent event stream
// and the embedded single-page UI.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/attack"
	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
	"github.com/betulaydurmuss/authtrail/internal/store"
)

// Meta describes the running instance to the panel.
type Meta struct {
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	Mode    string    `json:"mode"`
	Inputs  []string  `json:"inputs"`
	Config  any       `json:"config"`
}

// Options configure New.
type Options struct {
	Store *store.Store
	Log   *slog.Logger
	// Token, when set, must accompany every API request as a bearer token
	// or a token query parameter.
	Token     string
	Meta      Meta
	Heartbeat time.Duration
}

// Server is an http.Handler.
type Server struct {
	opt Options
	mux *http.ServeMux
}

// New wires the routes.
func New(opt Options) *Server {
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = 15 * time.Second
	}
	s := &Server{opt: opt, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.Handle("GET /api/meta", s.guard(s.meta))
	s.mux.Handle("GET /api/summary", s.guard(s.summary))
	s.mux.Handle("GET /api/findings", s.guard(s.findings))
	s.mux.Handle("GET /api/findings/{id}", s.guard(s.finding))
	s.mux.Handle("GET /api/events", s.guard(s.events))
	s.mux.Handle("GET /api/rules", s.guard(s.rules))
	s.mux.Handle("GET /api/stream", s.guard(s.stream))
	s.mux.Handle("GET /", uiHandler())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	start := time.Now()
	s.mux.ServeHTTP(w, r)
	if s.opt.Log != nil && r.URL.Path != "/api/stream" {
		s.opt.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "took", time.Since(start))
	}
}

func (s *Server) guard(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Token != "" {
			got := r.URL.Query().Get("token")
			if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				got = v
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="authtrail"`)
				writeError(w, http.StatusUnauthorized, "missing or wrong token")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}

func (s *Server) meta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.opt.Meta)
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) {
	sum, _ := s.opt.Store.Snapshot()
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	floor := detect.Info
	if v := q.Get("severity"); v != "" {
		var err error
		if floor, err = detect.ParseSeverity(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	rule, source := q.Get("rule"), q.Get("source")
	_, all := s.opt.Store.Snapshot()
	out := []detect.Finding{}
	for _, f := range all {
		if f.Severity < floor || (rule != "" && f.Rule != rule) {
			continue
		}
		if source != "" && f.Source != source && !contains(f.Sources, source) {
			continue
		}
		out = append(out, f)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) finding(w http.ResponseWriter, r *http.Request) {
	f, ok := s.opt.Store.Finding(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such finding")
		return
	}
	related := []parse.Event{}
	if f.Source != "" {
		related = s.opt.Store.Events(store.Filter{Source: f.Source, Limit: 60})
	} else if len(f.Users) == 1 {
		related = s.opt.Store.Events(store.Filter{User: f.Users[0], Limit: 60})
	}
	writeJSON(w, http.StatusOK, struct {
		detect.Finding
		URL     string        `json:"technique_url"`
		Related []parse.Event `json:"related"`
	}{f, f.Technique.URL(), related})
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	limit = min(max(limit, 0), 2000)
	writeJSON(w, http.StatusOK, s.opt.Store.Events(store.Filter{
		Source: q.Get("source"),
		User:   q.Get("user"),
		Kind:   parse.Kind(q.Get("kind")),
		Limit:  limit,
	}))
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Rules      []detect.Rule      `json:"rules"`
		Tactics    []string           `json:"tactics"`
		Techniques []attack.Technique `json:"techniques"`
	}{detect.Rules(), attack.Tactics, attack.All()})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")

	updates, cancel := s.opt.Store.Subscribe()
	defer cancel()
	_, findings := s.opt.Store.Snapshot()
	if err := sse(w, "hello", map[string]int{"findings": len(findings)}); err != nil {
		return
	}
	fl.Flush()

	beat := time.NewTicker(s.opt.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": beat\n\n"); err != nil {
				return
			}
		case u, ok := <-updates:
			if !ok {
				return
			}
			if err := sse(w, "update", u); err != nil {
				return
			}
		}
		fl.Flush()
	}
}

func sse(w http.ResponseWriter, event string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
