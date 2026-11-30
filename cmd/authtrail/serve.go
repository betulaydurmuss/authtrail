package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/demo"
	"github.com/betulaydurmuss/authtrail/internal/logging"
	"github.com/betulaydurmuss/authtrail/internal/parse"
	"github.com/betulaydurmuss/authtrail/internal/server"
	"github.com/betulaydurmuss/authtrail/internal/store"
	"github.com/betulaydurmuss/authtrail/internal/tail"
)

func init() {
	register(command{"serve", "host the live panel on a loopback address", serve})
}

func serve(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "[file ...]")
	addr := fs.String("addr", "127.0.0.1:8740", "listen address")
	allowRemote := fs.Bool("allow-remote", false, "permit a listen address other than loopback")
	token := fs.String("token", os.Getenv("AUTHTRAIL_TOKEN"), "API token (default $AUTHTRAIL_TOKEN)")
	follow := fs.String("follow", "", "log file to follow for live updates")
	demoMode := fs.Bool("demo", false, "serve a synthetic week plus a live trickle")
	rate := fs.Duration("demo-rate", 1200*time.Millisecond, "interval between synthetic live lines")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	year := yearFlag(fs)
	cfgFn := detectFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := cfgFn()
	if err != nil {
		return err
	}
	if err := guardAddr(*addr, *allowRemote); err != nil {
		return err
	}
	if !*demoMode && *follow == "" && fs.NArg() == 0 {
		return errors.New("nothing to serve: pass log files, -follow or -demo")
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}

	now := time.Now()
	p := parse.New(*year)
	mode, inputs := "files", append([]string(nil), fs.Args()...)
	var gen *demo.Generator
	if *demoMode {
		mode, inputs = "demo", []string{"synthetic auth.log (RFC 5737 addresses)"}
		p = parse.New(now.AddDate(0, 0, -7).Year())
		gen = demo.New(uint64(now.UnixNano())) //nolint:gosec // seed for synthetic data, sign is irrelevant
	}
	st := store.New(p, cfg)
	for _, name := range fs.Args() {
		if err := loadFile(st, name); err != nil {
			return err
		}
	}
	if gen != nil {
		r, w := io.Pipe()
		go func() { w.CloseWithError(gen.History(w, now)) }()
		if _, err := st.Load(r); err != nil {
			return err
		}
	}
	if *follow != "" {
		mode = "follow"
		inputs = append(inputs, *follow)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *follow != "" {
		go func() {
			err := tail.Follow(ctx, *follow, tail.Options{}, func(l string) { st.Ingest(l) })
			if err != nil {
				log.Error("follow stopped", "file", *follow, "err", err)
			}
		}()
	}
	if gen != nil {
		go func() {
			t := time.NewTicker(*rate)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case at := <-t.C:
					st.Ingest(gen.Live(at)...)
				}
			}
		}()
	}

	h := server.New(server.Options{
		Store: st,
		Log:   log,
		Token: *token,
		Meta:  server.Meta{Version: version, Started: now, Mode: mode, Inputs: inputs, Config: cfg},
	})
	srv := &http.Server{
		Addr:              *addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	sum, findings := st.Snapshot()
	log.Info("serving", "url", panelURL(ln.Addr().String(), *token), "mode", mode, "events", sum.Events, "findings", len(findings))
	fmt.Fprintf(stdout, "panel: %s\n", panelURL(ln.Addr().String(), *token))

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// guardAddr refuses a listen address outside loopback unless the operator
// opted in. An empty host means every interface.
func guardAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: the panel exposes log contents; use a loopback address or pass -allow-remote with -token", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
