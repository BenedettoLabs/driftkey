package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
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
	srv, err := ui.New(ui.Options{Config: cfg, Store: st, SSHConfigs: o.sshConfigs, Version: fmt.Sprintf("%s (%s)", version, commit)})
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
		if err := openBrowser(url); err != nil {
			fmt.Printf("(Could not open a browser automatically: %v. Open the link above yourself.)\n", err)
		}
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

func openBrowser(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "linux":
		return exec.Command("xdg-open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
	return fmt.Errorf("unsupported OS %s", runtime.GOOS)
}
