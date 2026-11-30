package main

import (
	"bufio"
	"io"
	"os"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/demo"
)

func init() {
	register(command{"demo", "write a synthetic auth.log with scripted attacks", writeDemo})
}

func writeDemo(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("demo", stderr, "")
	seed := fs.Uint64("seed", 7, "random seed; the same seed gives the same log")
	out := fs.String("out", "", "write to this file instead of stdout")
	end := fs.String("end", "", "last timestamp, RFC 3339 (default now)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	until := time.Now()
	if *end != "" {
		var err error
		if until, err = time.Parse(time.RFC3339, *end); err != nil {
			return err
		}
	}
	w := stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	bw := bufio.NewWriter(w)
	if err := demo.New(*seed).History(bw, until); err != nil {
		return err
	}
	return bw.Flush()
}
