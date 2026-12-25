package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/agent"
	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/export"
	"github.com/BenedettoLabs/driftkey/internal/incident"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

type incidentsOpts struct {
	json   bool
	story  string
	report string
	export string
	output string
	full   bool
	host   string // --export-host
	// html and htmlHost are --html and --html-host.
	html, htmlHost string
}

func newIncidentsCmd(g *globalOpts) *cobra.Command {
	o := &incidentsOpts{}
	cmd := &cobra.Command{
		Use:   "incidents",
		Short: "Link alerts and new changes across hosts into incidents",
		Long: "List alerts and unreviewed changes that share a clue (the same SSH key, file hash,\n" +
			"remote address, program or account) or turned up on the same host at about the same\n" +
			"time. Driftkey links them by itself. With --story <id>, the configured AI tells the\n" +
			"story of one incident: what most likely happened, how it spread, what to check first.\n" +
			"With --report <id>, it prints a draft incident report in Markdown to complete and share.\n" +
			"With --export <id>, it writes the case (report, data, check outputs, host facts,\n" +
			"indicators and an ATT&CK Navigator layer) to a zip file. Passwords, tokens and keys\n" +
			"are masked unless you add --full.\n" +
			"Without a shared clue, only a critical alert and another serious one on the same\n" +
			"host, within a day or both on its first scan, are listed as an incident. With\n" +
			"--export-host <target>, it writes that host's current alerts and unreviewed changes\n" +
			"to the same kind of zip file.\n" +
			"With --html <id> or --html-host <target>, it writes one HTML page to read, print or send:\n" +
			"no scripts and no links, with the same masking.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			return runIncidents(cmd.Context(), st, cfg, cmd.OutOrStdout(), *o)
		},
	}
	cmd.Flags().BoolVar(&o.json, "json", false, "print the incidents as JSON")
	cmd.Flags().StringVar(&o.report, "report", "", "print a draft incident report in Markdown for the incident with this ID (or the start of it)")
	cmd.Flags().StringVar(&o.export, "export", "", "write the case with this ID (or the start of it) to a zip file")
	cmd.Flags().StringVar(&o.host, "export-host", "", "write one host's current alerts and unreviewed changes to a zip file")
	cmd.Flags().StringVar(&o.html, "html", "", "write the report of the case with this ID (or the start of it) to an HTML file")
	cmd.Flags().StringVar(&o.htmlHost, "html-host", "", "write the report of one host's current alerts and unreviewed changes to an HTML file")
	cmd.Flags().StringVarP(&o.output, "output", "o", "", "with an --export or --html flag, the file to write (default case-<id>.zip or report-<id>.html); an existing file is never replaced")
	cmd.Flags().BoolVar(&o.full, "full", false, "with an --export or --html flag, do not mask passwords, tokens and keys")
	cmd.Flags().StringVar(&o.story, "story", "", "ask the AI for the story of the incident with this ID (or the start of it)")
	return cmd
}

func runIncidents(ctx context.Context, st *store.Store, cfg *config.Config, out io.Writer, o incidentsOpts) error {
	files := 0
	for _, v := range []string{o.export, o.host, o.html, o.htmlHost} {
		if v != "" {
			files++
		}
	}
	if files > 0 {
		if o.report != "" || o.story != "" || o.json {
			return errors.New("--export, --export-host, --html and --html-host cannot be used with --report, --story or --json")
		}
		if files > 1 {
			return errors.New("use only one of --export, --export-host, --html and --html-host")
		}
		return runExport(ctx, st, out, o)
	}
	if o.full || o.output != "" {
		return errors.New("--full and -o go with --export, --export-host, --html or --html-host")
	}
	incs, common, err := scan.Incidents(ctx, st)
	if err != nil {
		return err
	}
	if o.report != "" {
		inc, err := scan.FindIncident(ctx, st, o.report)
		if err != nil {
			return err
		}
		md, err := scan.IncidentReport(ctx, st, inc, version, cfg.AI.Redact)
		if err != nil {
			return err
		}
		_, err = io.WriteString(out, md)
		return err
	}
	if o.story != "" {
		inc, err := scan.FindIncident(ctx, st, o.story)
		if err != nil {
			return err
		}
		p, err := newProvider(cfg.AI)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Asking %s for the story of %q. This can take a minute...\n\n", p.Name(), inc.Title)
		story, err := scan.TellIncident(ctx, st, p, inc, cfg.AI.Redact)
		if err != nil {
			return err
		}
		if o.json {
			return json.NewEncoder(out).Encode(story)
		}
		printIncident(out, inc, story)
		logins, err := scan.IncidentLogins(ctx, st, inc)
		if err != nil {
			return err
		}
		printLogins(out, logins)
		return nil
	}
	if o.json {
		if incs == nil {
			incs = []incident.Incident{}
		}
		return json.NewEncoder(out).Encode(map[string]any{"incidents": incs, "widespread": common})
	}
	if len(incs) == 0 {
		fmt.Fprintln(out, "No incidents: no alerts or new changes share a clue, and no host has several serious alerts at once.")
		fmt.Fprintln(out, "To hand on one host's alerts and changes: driftkey incidents --export-host <target>")
	}
	for i, inc := range incs {
		if i > 0 {
			fmt.Fprintln(out)
		}
		story, _ := scan.LoadStory(ctx, st, inc.ID)
		printIncident(out, inc, story)
		logins, err := scan.IncidentLogins(ctx, st, inc)
		if err != nil {
			return err
		}
		printLogins(out, logins)
	}
	if len(common) > 0 {
		fmt.Fprintln(out, "\nNot used to link incidents (new on most of your hosts, usually a planned rollout):")
		for _, l := range common {
			fmt.Fprintf(out, "  %s %s on %d hosts\n", l.Type, oneLine(l.Value), l.Hosts)
		}
	}
	if len(incs) > 0 {
		fmt.Fprintln(out, "\nFor the AI's story of one: driftkey incidents --story <id>")
		fmt.Fprintln(out, "For a draft report to share: driftkey incidents --report <id> > report.md")
		fmt.Fprintln(out, "To hand the whole case on: driftkey incidents --export <id>")
		fmt.Fprintln(out, "For one page to send or print: driftkey incidents --html <id>")
	}
	return nil
}

// runExport writes a case to a new zip file that only the person can read.
func runExport(ctx context.Context, st *store.Store, out io.Writer, o incidentsOpts) (err error) {
	var c export.Case
	page := o.html != "" || o.htmlHost != ""
	if host := o.host + o.htmlHost; host != "" { // only one is set
		c, err = export.FindHost(ctx, st, host)
	} else {
		c, err = export.Find(ctx, st, o.export+o.html)
	}
	if err != nil {
		return err
	}
	path := o.output
	if path == "" {
		path = c.Filename(o.full)
		if page {
			path = c.HTMLFilename(o.full)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists; give another name with -o", path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(path)
		}
	}()
	opts := export.Options{Version: version, Full: o.full}
	res := &export.Result{}
	if page {
		var b []byte
		if b, err = export.HTML(ctx, st, c, opts); err == nil {
			_, err = f.Write(b)
		}
	} else {
		res, err = export.Write(ctx, st, f, c, opts)
	}
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s\n", oneLine(path))
	if o.full {
		fmt.Fprintln(out, "It is NOT masked: it can hold passwords, tokens and private keys from the hosts.")
	}
	if res.Closed {
		fmt.Fprintln(out, "This incident is closed, so only its saved report and summary are in it. See README.txt inside.")
	}
	if len(res.Cut) > 0 {
		fmt.Fprintln(out, "Some content was cut to stay under the size limit. See README.txt inside.")
	}
	return nil
}

// printLogins lists the logins that stand out around an incident.
func printLogins(out io.Writer, hosts []incident.HostLogins) {
	n := 0
	for _, h := range hosts {
		if h.Note != "" && h.LogFrom.IsZero() {
			fmt.Fprintf(out, "\n  SSH logins on %s are not known: %s.\n", oneLine(h.Target), oneLine(h.Note))
		}
		for _, l := range h.Logins {
			if len(l.Why) == 0 || n >= 10 {
				continue
			}
			if n++; n == 1 {
				fmt.Fprintln(out, "\n  SSH logins around this time that stand out:")
			}
			var why []string
			for _, w := range l.Why {
				why = append(why, incident.LoginReasons[w])
			}
			fmt.Fprintf(out, "    %s  %s: %s from %s (%s), %s\n", l.Last.Local().Format(time.DateTime), oneLine(h.Target), oneLine(l.User), oneLine(l.Address), oneLine(l.Method), strings.Join(why, "; "))
		}
	}
}

func printIncident(out io.Writer, inc incident.Incident, story *agent.Story) {
	n := len(inc.Events) + inc.Omitted
	fmt.Fprintf(out, "[%s] %s\n", strings.ToUpper(inc.Severity), oneLine(inc.Title))
	fmt.Fprintf(out, "  id %s · %d hosts · %d events · first seen %s\n", inc.ID[:12], len(inc.Hosts), n, inc.Start.Local().Format(time.DateTime))
	var links []string
	for _, l := range inc.Links {
		links = append(links, fmt.Sprintf("%s %s (%d hosts)", l.Type, oneLine(l.Value), l.Hosts))
	}
	if len(links) > 0 {
		fmt.Fprintf(out, "  linked by: %s\n", strings.Join(links, "; "))
	}
	hosts := inc.Hosts
	more := ""
	if len(hosts) > 12 {
		more = fmt.Sprintf(" and %d more", len(hosts)-12)
		hosts = hosts[:12]
	}
	fmt.Fprintf(out, "  hosts: %s%s\n", strings.Join(hosts, ", "), more)
	if story != nil {
		fmt.Fprintf(out, "\n  What happened (%s, %s confidence):\n    %s\n", oneLine(story.Model), story.Confidence, oneLine(story.Summary))
		if story.Warning != "" {
			fmt.Fprintf(out, "    Warning: %s\n", oneLine(story.Warning))
		}
		if story.EntryPoint != "" {
			fmt.Fprintf(out, "    How it started: %s\n", oneLine(story.EntryPoint))
		}
		if story.Spread != "" {
			fmt.Fprintf(out, "    How it spread: %s\n", oneLine(story.Spread))
		}
		for i, s := range story.NextSteps {
			fmt.Fprintf(out, "    %d. %s\n", i+1, oneLine(s))
		}
	}
	fmt.Fprintln(out, "\n  Timeline (when a scan first saw each event):")
	rows := inc.Rows()
	for _, r := range rows {
		where := r.Target
		if len(r.Hosts) > 1 {
			where = fmt.Sprintf("%d hosts", len(r.Hosts))
		}
		fmt.Fprintf(out, "    %s  %-8s %-14s %s\n", r.Seen.Local().Format(time.DateTime), strings.ToUpper(r.Severity), oneLine(where), oneLine(r.Title))
	}
}

// oneLine keeps target text on one line with no terminal control codes.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
