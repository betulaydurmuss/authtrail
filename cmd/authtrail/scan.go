package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
	"github.com/betulaydurmuss/authtrail/internal/parse"
	"github.com/betulaydurmuss/authtrail/internal/report"
)

// errFindings makes scan exit non-zero when -fail-on is met.
var errFindings = errors.New("findings at or above the -fail-on severity")

func init() {
	register(command{"scan", "analyse log files once and print findings", scan})
}

func scan(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("scan", stderr, "<file|-> ...")
	format := fs.String("format", "table", "output format: "+strings.Join(report.Formats, ", "))
	minSev := fs.String("min-severity", "info", "hide findings below this severity")
	failOn := fs.String("fail-on", "", "exit 1 when a finding reaches this severity")
	year := yearFlag(fs)
	cfgFn := detectFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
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

	p := parse.New(*year)
	var (
		events []parse.Event
		lines  int
	)
	for _, name := range fs.Args() {
		evs, st, err := readFile(p, name)
		if err != nil {
			return err
		}
		events = append(events, evs...)
		lines += st.Lines
	}

	all := detect.Run(events, cfg)
	shown := all[:0:0]
	for _, f := range all {
		if f.Severity >= floor {
			shown = append(shown, f)
		}
	}
	sum := report.Build(events, all, lines, time.Now())
	if err := report.Render(stdout, *format, sum, shown); err != nil {
		return err
	}
	if *failOn != "" {
		gate, err := detect.ParseSeverity(*failOn)
		if err != nil {
			return err
		}
		for _, f := range all {
			if f.Severity >= gate {
				return errFindings
			}
		}
	}
	return nil
}

func readFile(p *parse.Parser, name string) ([]parse.Event, parse.Stats, error) {
	if name == "-" {
		return p.All(os.Stdin)
	}
	f, err := os.Open(name) // #nosec G304 -- the operator names the log to read
	if err != nil {
		return nil, parse.Stats{}, err
	}
	defer func() { _ = f.Close() }()
	evs, st, err := p.All(f)
	if err != nil {
		return nil, st, fmt.Errorf("%s: %w", name, err)
	}
	return evs, st, nil
}
