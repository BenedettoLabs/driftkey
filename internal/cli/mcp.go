package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/mcpserver"
)

type mcpOpts struct {
	http      string
	tokenFile string
	setup     bool
}

func newMCPCmd(g *globalOpts) *cobra.Command {
	o := &mcpOpts{}
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Let AI assistants read Driftkey's records over MCP",
		Long: "Serve Driftkey's records to any AI assistant that supports the Model Context Protocol,\n" +
			"whatever model it uses. The tools only read what Driftkey recorded (hosts, alerts,\n" +
			"incidents, and a structured fleet search); nothing runs on a host and nothing changes.\n" +
			"Every call is saved and shown live on the dashboard's Assistant page.\n\n" +
			"By default it talks over stdin and stdout: set your client to start `driftkey mcp`.\n" +
			"For clients that connect to a URL, use --http 127.0.0.1:8767; requests then need the\n" +
			"token from --token-file. Run `driftkey mcp --setup` for settings to paste into a client.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.tokenFile == "" {
				p, err := config.DefaultPath()
				if err != nil {
					return err
				}
				o.tokenFile = filepath.Join(filepath.Dir(p), "mcp-token")
			}
			if o.setup {
				return printMCPSetup(cmd.OutOrStdout(), g, o)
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
			srv := mcpserver.New(mcpserver.Options{Store: st, Version: version, Redact: cfg.AI.Redact, SaveAnswers: cfg.MCP.SaveAnswers})
			if o.http == "" {
				return srv.Run(cmd.Context(), &mcp.StdioTransport{})
			}
			if err := mcpserver.CheckLoopback(o.http); err != nil {
				return err
			}
			token, err := mcpserver.LoadToken(o.tokenFile)
			if err != nil {
				return err
			}
			ln, err := net.Listen("tcp", o.http)
			if err != nil {
				return err
			}
			hs := &http.Server{Handler: mcpserver.HTTPHandler(srv, token), ReadHeaderTimeout: 10 * time.Second}
			fmt.Fprintf(cmd.ErrOrStderr(), "Driftkey MCP server at http://%s/ (token in %s). Press Ctrl+C to stop.\n", ln.Addr(), o.tokenFile)
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			go func() { <-ctx.Done(); _ = hs.Close() }()
			if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&o.http, "http", "", "serve over HTTP on this loopback address instead of stdin/stdout, like 127.0.0.1:8767")
	cmd.Flags().StringVar(&o.tokenFile, "token-file", "", "file holding the HTTP token, created if missing (default next to the config file)")
	cmd.Flags().BoolVar(&o.setup, "setup", false, "print settings to paste into an MCP client, and exit")
	return cmd
}

// printMCPSetup prints the two common client settings shapes with this
// binary's absolute path.
func printMCPSetup(out io.Writer, g *globalOpts, o *mcpOpts) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	args := []string{"mcp"}
	if g.configPath != "" {
		args = append([]string{"--config", g.configPath}, args...)
	}
	if g.storePath != "" {
		args = append([]string{"--store", g.storePath}, args...)
	}
	stdio, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{"driftkey": map[string]any{"command": exe, "args": args}}}, "", "  ")
	fmt.Fprintf(out, "Clients that start a program (most desktop apps and editors). Add this to the\nclient's MCP settings:\n\n%s\n\n", stdio)
	fmt.Fprintf(out, "Clients that connect to a URL: start the server with\n\n  %s %s --http 127.0.0.1:8767\n\n"+
		"then use the URL http://127.0.0.1:8767/ with the header\n\n  Authorization: Bearer <the token in %s>\n\n"+
		"The token file is created on the first --http start. Keep it private.\n", exe, joinArgs(args), o.tokenFile)
	return nil
}

func joinArgs(a []string) string { return strings.Join(a, " ") }
