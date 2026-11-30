package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/betulaydurmuss/authtrail/internal/detect"
)

func init() {
	register(command{"rules", "list detection rules and their ATT&CK techniques", rules})
}

func rules(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("rules", stderr, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tTECHNIQUE\tTACTIC\tDESCRIPTION")
	for _, r := range detect.Rules() {
		fmt.Fprintf(tw, "%s\t%s %s\t%s\t%s\n", r.Name, r.Technique.ID, r.Technique.Name, r.Technique.Tactic, r.Describe)
	}
	return tw.Flush()
}
