package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/sweep"
)

type sweepOpts struct {
	file                       string
	asJSON, asCSV, failOnMatch bool
}

func newSweepCmd(g *globalOpts) *cobra.Command {
	o := &sweepOpts{}
	cmd := &cobra.Command{
		Use:   "sweep [indicator...]",
		Short: "Check which scanned hosts have ever shown an indicator",
		Long: "Search every stored scan for indicators from an alert or report: IP addresses and\n" +
			"ranges, SHA-256 hashes, SSH key fingerprints, full paths, and process, user or\n" +
			"service names. Defanged forms such as hxxp and [.] are accepted. Nothing runs on a\n" +
			"host, so it shows only what earlier scans recorded: \"" + sweep.NotSeen + "\"\n" +
			"does not mean a host is clean. Domain names and MD5 or SHA-1 hashes are not recorded.\n\n" +
			"Separate indicators with spaces, commas or new lines, at most 200.\n" +
			"The exit code is 0 when the search ran, whatever it found. With --fail-on-match it\n" +
			"is 3 if anything was seen.",
		Example: "  driftkey sweep 203.0.113[.]7 /tmp/.x xmrig\n  driftkey sweep --file iocs.txt --csv > sweep.csv\n  pbpaste | driftkey sweep --file - --fail-on-match",
		RunE: func(cmd *cobra.Command, args []string) error {
			if o.asJSON && o.asCSV {
				return errors.New("choose --json or --csv, not both")
			}
			text := strings.Join(args, "\n")
			if o.file != "" {
				data, err := readIndicators(o.file, cmd.InOrStdin())
				if err != nil {
					return err
				}
				text += "\n" + data
			}
			in, err := sweep.Parse(text)
			if err != nil {
				return err
			}
			// A script must not take "nothing could be searched" for a miss.
			if len(in.Indicators) == 0 {
				var why []string
				for _, u := range in.Unusable {
					why = append(why, u.Input+": "+u.Reason)
				}
				return fmt.Errorf("nothing to search for\n  %s", strings.Join(why, "\n  "))
			}
			cfg, err := g.load()
			if err != nil {
				return err
			}
			st, err := openStore(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer st.Close()
			res, err := sweep.Run(cmd.Context(), st, in)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch {
			case o.asJSON:
				err = json.NewEncoder(out).Encode(res)
			case o.asCSV:
				_, err = io.WriteString(out, res.CSV())
				// The table has no room for what was not searched.
				for _, line := range res.Coverage() {
					fmt.Fprintln(cmd.ErrOrStderr(), oneLine(line))
				}
			default:
				printSweep(out, res)
			}
			if err != nil {
				return err
			}
			if o.failOnMatch && res.Matched() {
				return exitCode(3)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&o.file, "file", "", "read indicators from this file, or - for standard input")
	cmd.Flags().BoolVar(&o.asJSON, "json", false, "print the result as JSON")
	cmd.Flags().BoolVar(&o.asCSV, "csv", false, "print the result as CSV; what was searched goes to standard error")
	cmd.Flags().BoolVar(&o.failOnMatch, "fail-on-match", false, "exit with code 3 if any indicator was seen")
	return cmd
}

func readIndicators(path string, stdin io.Reader) (string, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	// One byte over the limit is enough for Parse to refuse it.
	data, err := io.ReadAll(io.LimitReader(r, sweep.MaxTable+1))
	return string(data), err
}

func printSweep(out io.Writer, res *sweep.Result) {
	printIndicators(out, res)
	fmt.Fprintln(out)
	for _, line := range res.Coverage() {
		fmt.Fprintln(out, oneLine(line))
	}
}

func printIndicators(out io.Writer, res *sweep.Result) {
	for _, m := range res.Indicators {
		fmt.Fprintf(out, "%s (%s): %s\n", oneLine(m.Value), m.Type, m.Summary)
		host := ""
		for _, s := range m.Sightings {
			if s.Host != host {
				host = s.Host
				fmt.Fprintf(out, "  %s\n", oneLine(host))
			}
			seen := "first " + sweepDay(s) + ", "
			switch {
			case s.BaselineOnly:
				seen += "from the baseline; scan details no longer stored"
			case s.InLatest:
				seen += "in the latest scan"
			default:
				seen += "last " + s.LastSeen.UTC().Format("2006-01-02") + ", not in the latest scan"
			}
			fmt.Fprintf(out, "    %-14s %s [%s]\n", s.Kind, oneLine(s.Where), seen)
		}
		if m.Capped {
			fmt.Fprintln(out, "  More places matched than are listed. Every matching host is shown.")
		}
	}
	for _, u := range res.Unusable {
		fmt.Fprintf(out, "Not searched: %s: %s\n", oneLine(u.Input), u.Reason)
	}
}

func sweepDay(s sweep.Sighting) string {
	if s.FirstSeen.IsZero() {
		return "date unknown"
	}
	return s.FirstSeen.UTC().Format("2006-01-02")
}
