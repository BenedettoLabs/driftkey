package cli

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/ui"
)

type uiOpts struct {
	addr       string
	noOpen     bool
	sshConfigs []string
}

func newUICmd(g *globalOpts) *cobra.Command {
	o := &uiOpts{}
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Open Driftkey's web interface in your browser",
		Long: "Start Driftkey's web interface on this computer and open it in your browser.\n" +
			"It listens on the loopback address only and is protected by a one-time token\n" +
			"in the link it prints. Press Ctrl+C to stop it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runUI(cmd.Context(), g, o)
		},
	}
	cmd.Flags().StringVar(&o.addr, "addr", "127.0.0.1:8765", "loopback address to listen on (use port 0 for any free port)")
	cmd.Flags().BoolVar(&o.noOpen, "no-open", false, "print the link without opening a browser")
	cmd.Flags().StringArrayVar(&o.sshConfigs, "ssh-config", nil, "extra OpenSSH client config file (repeatable, globs allowed)")
	return cmd
}

func runUI(ctx context.Context, g *globalOpts, o *uiOpts) error {
	if !ui.IsLoopback(o.addr) {
		return fmt.Errorf("--addr %q is not a loopback address; the UI only listens on 127.0.0.1, ::1 or localhost", o.addr)
	}
	cfg, err := g.load()
	if err != nil {
		return err
	}
	st, err := openStoreKeeping(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	return serveUI(ctx, ui.Options{Config: cfg, Store: st, SSHConfigs: o.sshConfigs, Version: versionString()}, o)
}

// serveUI runs the web interface until ctx ends.
func serveUI(ctx context.Context, opts ui.Options, o *uiOpts) error {
	srv, err := ui.New(opts)
	if err != nil {
		return err
	}
	defer srv.Close() // runs before the store closes

	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w (is another `driftkey ui` running? try --addr 127.0.0.1:0)", o.addr, err)
	}
	addr := ln.Addr().String()
	hs := &http.Server{
		Handler:           srv.Handler(addr),
		ReadHeaderTimeout: 10 * time.Second,
	}

	url := fmt.Sprintf("http://%s/#token=%s", addr, srv.Token())
	fmt.Printf("Driftkey UI is running at:\n\n  %s\n\nKeep this link private: it grants access to scans. Press Ctrl+C to stop.\n", url)
	if !o.noOpen {
		remove, err := openBrowser(url)
		if err != nil {
			fmt.Printf("(Could not open a browser automatically: %v. Open the link above yourself.)\n", err)
		}
		defer remove()
		defer time.AfterFunc(pageLife, remove).Stop()
	}

	// Scheduled scans run while the UI does; stop them before the store closes.
	schedCtx, stopSchedules := context.WithCancel(ctx)
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		srv.RunSchedules(schedCtx)
	}()
	defer func() {
		stopSchedules()
		<-schedDone
	}()

	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		fmt.Println("\nStopping Driftkey UI.")
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	}
}

// pageLife is how long the page that sends the browser to the dashboard is
// kept: long enough for a browser to start.
const pageLife = 30 * time.Second

// openBrowser opens link in the default browser. The link holds the
// dashboard's token, and other users of this computer can read a process's
// arguments, so the browser is given a private file that redirects to the
// link instead. The returned func removes the file; call it when done.
func openBrowser(link string) (func(), error) {
	return openRedirect(link, openFile)
}

func openRedirect(link string, open func(path string) error) (func(), error) {
	dir, err := os.MkdirTemp("", "driftkey-open-") // 0700
	if err != nil {
		return func() {}, err
	}
	remove := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, "open.html")
	to := html.EscapeString(link)
	page := `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + to +
		`"><title>Driftkey</title><p><a href="` + to + `">Open Driftkey</a></p>`
	if err := os.WriteFile(path, []byte(page), 0o600); err != nil {
		remove()
		return func() {}, err
	}
	if err := open(path); err != nil {
		remove()
		return func() {}, err
	}
	return remove, nil
}

// browserCommand is the command that opens a file in the default browser.
func browserCommand(goos, path string) (*exec.Cmd, error) {
	switch goos {
	case "darwin":
		return exec.Command("open", path), nil
	case "linux":
		return exec.Command("xdg-open", path), nil
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", path), nil
	}
	return nil, fmt.Errorf("unsupported OS %s", goos)
}

func openFile(path string) error {
	cmd, err := browserCommand(runtime.GOOS, path)
	if err != nil {
		return err
	}
	return cmd.Start()
}
