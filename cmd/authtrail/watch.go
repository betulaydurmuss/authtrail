package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
	"github.com/betulaydurmuss/authtrail/internal/store"
	"github.com/betulaydurmuss/authtrail/internal/tail"
)

func init() {
	register(command{"watch", "follow a log file and print findings as they appear", watch})
}

func watch(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("watch", stderr, "<file>")
	fromStart := fs.Bool("from-start", false, "read the existing content before following")
	interval := fs.Duration("interval", 500*time.Millisecond, "poll interval")
	minSev := fs.String("min-severity", "low", "print findings at or above this severity")
	year := yearFlag(fs)
	cfgFn := detectFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errUsage
	}
	cfg, err := cfgFn()
	if err != nil {
		return err
	}
	floor, err := detect.ParseSeverity(*minSev)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st := store.New(parse.New(*year), cfg)
	emit := func(found []detect.Finding) {
		for _, f := range found {
			if f.Severity >= floor {
				fmt.Fprintf(stdout, "%s  %-8s %-22s %-10s %s\n", f.Last.Format(time.DateTime),
					strings.ToUpper(f.Severity.String()), f.Rule, f.Technique.ID, f.Summary)
			}
		}
	}
	if *fromStart {
		// One bulk pass is far cheaper than re-running detection per line.
		if err := loadFile(st, fs.Arg(0)); err != nil {
			return err
		}
		_, existing := st.Snapshot()
		emit(existing)
	}

	updates, cancel := st.Subscribe()
	defer cancel()
	go func() {
		for u := range updates {
			emit(u.New)
		}
	}()
	fmt.Fprintf(stderr, "watching %s (ctrl-c to stop)\n", fs.Arg(0))
	return tail.Follow(ctx, fs.Arg(0), tail.Options{Interval: *interval}, func(line string) {
		st.Ingest(line)
	})
}

func loadFile(st *store.Store, name string) error {
	f, err := os.Open(name) // #nosec G304 -- the operator names the log to read
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = st.Load(f)
	return err
}
