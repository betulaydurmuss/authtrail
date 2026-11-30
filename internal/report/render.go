package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/authtrail/internal/detect"
)

// Formats lists the output formats Render accepts.
var Formats = []string{"table", "json", "markdown"}

// Render writes the summary and findings in the named format.
func Render(w io.Writer, format string, s Summary, fs []detect.Finding) error {
	switch format {
	case "table", "":
		return table(w, s, fs)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Summary  Summary          `json:"summary"`
			Findings []detect.Finding `json:"findings"`
		}{s, nonNil(fs)})
	case "markdown", "md":
		return markdown(w, s, fs)
	default:
		return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
	}
}

func table(w io.Writer, s Summary, fs []detect.Finding) error {
	b := &errWriter{w: w}
	b.printf("authtrail: %d lines, %d events, %s\n", s.Lines, s.Events, span(s))
	b.printf("failed %d  accepted %d  invalid %d  sudo %d  sources %d  accounts %d  risk %d/100\n\n",
		s.Failed, s.Accepted, s.Invalid, s.Sudo, s.UniqueSources, s.UniqueUsers, s.Risk)
	if len(fs) == 0 {
		b.printf("no findings\n")
		return b.err
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRULE\tTECHNIQUE\tSOURCE\tCOUNT\tFIRST SEEN\tSUMMARY")
	for _, f := range fs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			strings.ToUpper(f.Severity.String()), f.Rule, f.Technique.ID, orDash(f.Source),
			f.Count, f.First.Format("2006-01-02 15:04:05"), f.Summary)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	return b.err
}

func markdown(w io.Writer, s Summary, fs []detect.Finding) error {
	b := &errWriter{w: w}
	b.printf("# authtrail report\n\n")
	b.printf("Window: %s  \nLines: %d, events: %d, risk: **%d/100**\n\n", span(s), s.Lines, s.Events, s.Risk)
	b.printf("| Failed | Accepted | Invalid users | Sudo | Sources | Accounts |\n|---:|---:|---:|---:|---:|---:|\n")
	b.printf("| %d | %d | %d | %d | %d | %d |\n\n", s.Failed, s.Accepted, s.Invalid, s.Sudo, s.UniqueSources, s.UniqueUsers)
	b.printf("## Findings\n\n")
	if len(fs) == 0 {
		b.printf("No findings.\n")
		return b.err
	}
	b.printf("| Severity | Rule | Technique | Source | Count | First seen | Summary |\n|---|---|---|---|---:|---|---|\n")
	for _, f := range fs {
		b.printf("| %s | `%s` | [%s](%s) %s | %s | %d | %s | %s |\n",
			f.Severity, f.Rule, f.Technique.ID, f.Technique.URL(), f.Technique.Name,
			orDash(f.Source), f.Count, f.First.Format(time.DateTime), mdEscape(f.Summary))
	}
	b.printf("\n## Top sources\n\n| Address | Failed | Accepted | Accounts | Worst |\n|---|---:|---:|---:|---|\n")
	for _, src := range s.Sources[:min(len(s.Sources), 10)] {
		b.printf("| %s | %d | %d | %d | %s |\n", src.Addr, src.Failed, src.Accepted, src.Users, orDash(src.Severity))
	}
	return b.err
}

func span(s Summary) string {
	if s.From.IsZero() {
		return "no timestamps"
	}
	return s.From.Format(time.DateTime) + " to " + s.To.Format(time.DateTime)
}

func orDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func mdEscape(v string) string { return strings.ReplaceAll(v, "|", `\|`) }

func nonNil(fs []detect.Finding) []detect.Finding {
	if fs == nil {
		return []detect.Finding{}
	}
	return fs
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *errWriter) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(e, format, args...)
}
