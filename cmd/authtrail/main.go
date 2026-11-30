// Command authtrail reads SSH and sudo authentication logs, flags attack
// patterns mapped to MITRE ATT&CK and serves a live panel.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) error
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

// errUsage marks errors already explained by a usage message.
var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stderr)
		return 2
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "authtrail: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	if err := c.run(args[1:], stdout, stderr); err != nil {
		if errors.Is(err, errUsage) || errors.Is(err, flag.ErrHelp) {
			return 2
		}
		fmt.Fprintf(stderr, "authtrail %s: %v\n", c.name, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "authtrail - SSH and sudo log analysis mapped to MITRE ATT&CK")
	fmt.Fprintln(w, "\nusage: authtrail <command> [flags] [files]")
	fmt.Fprintln(w, "\ncommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-8s %s\n", n, commands[n].summary)
	}
	fmt.Fprintln(w, "\nrun 'authtrail <command> -h' for the flags of one command")
}

// detectFlags registers the tuning flags shared by scan, watch and serve.
func detectFlags(fs *flag.FlagSet) func() (detect.Config, error) {
	cfg := detect.Defaults()
	fs.DurationVar(&cfg.Gap, "gap", cfg.Gap, "quiet time that ends a burst")
	fs.DurationVar(&cfg.Lookback, "lookback", cfg.Lookback, "how far back failures count against a later success")
	fs.IntVar(&cfg.BruteFailures, "brute", cfg.BruteFailures, "failures from one source that make a brute-force burst")
	fs.IntVar(&cfg.SprayUsers, "spray-users", cfg.SprayUsers, "accounts one source must try to count as spraying")
	hours := fs.String("work-hours", fmt.Sprintf("%d-%d", cfg.WorkStart, cfg.WorkEnd), "local working hours, start-end")
	return func() (detect.Config, error) {
		var err error
		cfg.WorkStart, cfg.WorkEnd, err = parseHours(*hours)
		return cfg, err
	}
}

func parseHours(s string) (int, int, error) {
	var a, b int
	if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d-%d", &a, &b); err != nil || a < 0 || b > 24 || a >= b {
		return 0, 0, fmt.Errorf("work hours %q: want start-end within 0-24", s)
	}
	return a, b, nil
}

func newFlags(name string, stderr io.Writer, args string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: authtrail %s [flags] %s\n\nflags:\n", name, args)
		fs.PrintDefaults()
	}
	return fs
}

func yearFlag(fs *flag.FlagSet) *int {
	return fs.Int("year", time.Now().Year(), "year for syslog timestamps that omit it")
}

func init() {
	register(command{"version", "print the version", func(_ []string, stdout, _ io.Writer) error {
		_, err := fmt.Fprintln(stdout, "authtrail", version)
		return err
	}})
}
