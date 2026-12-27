package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/inventory"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func newSetupCmd() *cobra.Command {
	var key, from, user string
	var locked, windows, winrm bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Print the script that prepares a host for scanning",
		Long: "Print a shell script that creates a key-only scan user with sudo rights on a host.\n" +
			"Review it, then run it there as root. Driftkey itself never changes a host.\n\n" +
			"With --locked, the host runs only the read-only scripts of this version of Driftkey as root.\n" +
			"A stolen key then cannot change the host. Run the script there again after updating Driftkey.\n\n" +
			"With --windows it is a PowerShell script for a Windows host, which Driftkey then reaches over SSH,\n" +
			"or with --winrm over WinRM.\n\n" +
			"Create a key for Driftkey first:\n  ssh-keygen -t ed25519 -f ~/.ssh/driftkey_ed25519\n  ssh-add ~/.ssh/driftkey_ed25519",
		Example: "  driftkey setup --locked --from 192.0.2.10 > setup-target.sh\n  ssh admin@server sudo sh < setup-target.sh\n  driftkey setup --windows --from 192.0.2.10 > setup-target.ps1",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			windows = windows || winrm
			if windows && locked {
				return errors.New("--locked is for Linux hosts")
			}
			pub, err := "", error(nil)
			if !winrm {
				if pub, err = readPublicKey(key); err != nil {
					return err
				}
			}
			script := ""
			if windows {
				script, err = inventory.WindowsSetupScript(pub, from, user, winrm)
			} else {
				script, err = inventory.SetupScript(pub, from, user, locked)
			}
			if err != nil {
				return err
			}
			_, err = io.WriteString(cmd.OutOrStdout(), script)
			return err
		},
	}
	cmd.Flags().StringVar(&key, "key", "~/.ssh/driftkey_ed25519.pub", "public key file of the key Driftkey will use")
	cmd.Flags().StringVar(&from, "from", "", "only accept the key from this address or CIDR range (recommended)")
	cmd.Flags().StringVar(&user, "user", inventory.DefaultScanUser, "user to create")
	cmd.Flags().BoolVar(&locked, "locked", false, "let the user run only Driftkey's own read-only scripts as root (recommended)")
	cmd.Flags().BoolVar(&windows, "windows", false, "print the script for a Windows host")
	cmd.Flags().BoolVar(&winrm, "winrm", false, "print the script for a Windows host reached over WinRM, with a password")
	return cmd
}

func newHostsImportCmd(g *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "import <file>",
		Short: "Add hosts from a CSV, a plain list or an Ansible inventory",
		Long: "Add hosts from a file: one user@host:port per line, CSV with the columns\n" +
			"name,address,user,port,key,jump,groups,connect, or an Ansible inventory (INI or YAML).\n" +
			"A host already added under the same name is replaced. Use - to read standard input.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var r io.Reader = cmd.InOrStdin()
			if args[0] != "-" {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}
				defer f.Close()
				r = f
			}
			data, err := io.ReadAll(io.LimitReader(r, inventory.MaxImportBytes+1))
			if err != nil {
				return err
			}
			rows, err := inventory.Parse(data)
			if err != nil {
				return err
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
			var good []store.InventoryHost
			groups := map[string][]string{}
			bad := 0
			for _, row := range rows {
				if row.Error != "" {
					bad++
					fmt.Fprintf(cmd.ErrOrStderr(), "skipped %s: %s\n", terminalSafe(row.Host.Name), row.Error)
					continue
				}
				good = append(good, row.Host)
				groups[row.Host.Name] = row.Groups
			}
			if len(good) == 0 {
				return errors.New("no host could be added")
			}
			if err := st.SaveInventory(cmd.Context(), good, groups); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Added %d host(s), skipped %d.\n", len(good), bad)
			return nil
		},
	}
}

// terminalSafe drops control characters from text that came from a file.
func terminalSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func readPublicKey(path string) (string, error) {
	p := config.ExpandHome(path)
	data, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("read the public key: %w\ncreate one with: ssh-keygen -t ed25519 -f ~/.ssh/driftkey_ed25519", err)
	}
	if len(data) > 16<<10 {
		return "", errors.New("that is not a public key file")
	}
	return string(data), nil
}
