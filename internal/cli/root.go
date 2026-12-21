package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/rwendell/sesame/internal/vault"
)

// version is set at build time with:
// -ldflags "-X github.com/rwendell/sesame/internal/cli.version=v0.1.0"
var version = "dev"

// Main runs the CLI.
func Main() {
	name := invokedName()
	if err := newRoot(name).Execute(); err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		os.Exit(1)
	}
}

// buildVersion falls back to the module version recorded by go install.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return version
}

// invokedName keeps help and completion consistent whether the binary is run
// as "sesame" or through the short "sm" symlink.
func invokedName() string {
	name := filepath.Base(os.Args[0])
	if name == "sm" || name == "sesame" {
		return name
	}
	return "sesame"
}

func newRoot(name string) *cobra.Command {
	v := vault.Default()

	root := &cobra.Command{
		Use:           name,
		Short:         "Age-encrypted secrets for the shell",
		Version:       buildVersion(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Long: `Age-encrypted secrets for the shell.

Secrets are stored as one age file per name in ~/.secrets by default.`,
	}

	root.AddGroup(
		&cobra.Group{ID: "secrets", Title: "Secrets:"},
		&cobra.Group{ID: "tools", Title: "Tools:"},
	)

	var listLong bool
	list := &cobra.Command{
		Use:               "list",
		Aliases:           []string{"ls"},
		GroupID:           "secrets",
		Short:             "List secret names",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := v.EnsureDir(); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if listLong {
				entries, err := v.Entries()
				if err != nil {
					return err
				}
				w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
				for _, entry := range entries {
					fmt.Fprintf(w, "%s\t%d\t%s\t%s\n",
						entry.Mode, entry.Size,
						entry.ModTime.Local().Format("2006-01-02 15:04"), entry.Name)
				}
				return w.Flush()
			}
			names, err := v.Names()
			if err != nil {
				return err
			}
			for _, name := range names {
				fmt.Fprintln(out, name)
			}
			return nil
		},
	}
	list.Flags().BoolVarP(&listLong, "long", "l", false, "show mode, ciphertext size, and modification time")

	get := &cobra.Command{
		Use:               "get <name>",
		GroupID:           "secrets",
		Short:             "Decrypt a secret to stdout",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeNames(v),
		RunE: func(cmd *cobra.Command, args []string) error {
			value, err := v.Get(args[0])
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("secret %q not found; run `%s list`", args[0], cmd.Root().Name())
			}
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			terminal := false
			if file, ok := out.(*os.File); ok {
				terminal = term.IsTerminal(int(file.Fd()))
			}
			return writeSecret(out, value, terminal)
		},
	}

	store := &cobra.Command{
		Use:               "store <name>",
		GroupID:           "secrets",
		Short:             "Encrypt a secret from stdin or a hidden prompt",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeNames(v),
		Long: `Encrypt a secret from stdin or a hidden prompt.

After a successful store, SESAME_POST_STORE (if set) is run as a shell command
with the stored path appended; $SESAME_PATH and $SESAME_NAME are also set.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !vault.ValidName(name) {
				return fmt.Errorf("invalid name %q: use letters, numbers, dot, underscore or dash", name)
			}
			value, err := readSecret(name)
			if err != nil {
				return err
			}
			if len(value) == 0 {
				return errors.New("empty secret, aborting")
			}
			if err := v.Store(name, value); err != nil {
				return err
			}

			path := v.Path(name)
			runPostStore(path, name, cmd.OutOrStdout(), cmd.ErrOrStderr())
			fmt.Fprintf(cmd.ErrOrStderr(), "Stored encrypted: %s\n", path)
			return nil
		},
	}

	env := &cobra.Command{
		Use:               "env [filter]",
		GroupID:           "tools",
		Short:             "Print export statements for mapped keys",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeNames(v),
		Long: `Print export statements for names listed in the env mapping file.

The mapping file is $XDG_CONFIG_HOME/sesame/env (or SESAME_ENV_FILE), with one
secret-name=ENV_VAR per line.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			filter := ""
			if len(args) == 1 {
				filter = args[0]
			}
			mappings, err := loadEnvMap()
			if err != nil {
				return err
			}
			names, err := v.Names()
			if err != nil {
				return err
			}
			for _, name := range names {
				varName, ok := mappings[name]
				if !ok || (filter != "" && !strings.Contains(name, filter)) {
					continue
				}
				value, err := v.Get(name)
				if err != nil {
					return err
				}
				// Command substitution strips trailing newlines from a
				// secret, so match that instead of exporting one.
				value = bytes.TrimRight(value, "\n")
				fmt.Fprintf(cmd.OutOrStdout(), "export %s=%s\n", varName, shQuote(string(value)))
			}
			return nil
		},
	}

	pushGH := &cobra.Command{
		Use:                "push-gh <store-name> <gh-secret-name> [gh secret set flags...]",
		GroupID:            "tools",
		Short:              "Push a secret to GitHub Actions without printing it",
		DisableFlagParsing: true,
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			if len(args) == 0 {
				return completeNames(v)(cmd, args, toComplete)
			}
			return nil, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
				return cmd.Help()
			}
			if len(args) < 2 {
				return fmt.Errorf("usage: %s push-gh <store-name> <gh-secret-name> [gh secret set flags...]", cmd.Root().Name())
			}
			value, err := v.Get(args[0])
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("secret %q not found; run `%s list`", args[0], cmd.Root().Name())
			}
			if err != nil {
				return err
			}

			gh := exec.Command("gh", append([]string{"secret", "set", args[1]}, args[2:]...)...)
			gh.Stdin = bytes.NewReader(value)
			gh.Stdout = cmd.OutOrStdout()
			gh.Stderr = cmd.ErrOrStderr()
			if err := gh.Run(); err != nil {
				return fmt.Errorf("gh secret set: %w", err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Pushed %q -> secret %q %s\n", args[0], args[1], strings.Join(args[2:], " "))
			return nil
		},
	}

	cleanCmd := newCleanCmd(v)
	cleanCmd.GroupID = "tools"
	root.AddCommand(list, get, store, env, pushGH, cleanCmd, newCompletionCmd())
	return root
}

func newCompletionCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               "completion",
		Short:             "Generate or install shell completions",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		shell := shell
		cmd.AddCommand(&cobra.Command{
			Use:               shell,
			Short:             "Generate the " + shell + " completion script",
			Args:              cobra.NoArgs,
			ValidArgsFunction: cobra.NoFileCompletions,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return writeCompletion(cmd.Root(), shell, cmd.OutOrStdout())
			},
		})
	}
	cmd.AddCommand(&cobra.Command{
		Use:               "install [bash|zsh|fish]",
		Short:             "Install completions for sesame and sm",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cobra.FixedCompletions([]string{"bash", "zsh", "fish"}, cobra.ShellCompDirectiveNoFileComp),
		RunE: func(cmd *cobra.Command, args []string) error {
			shell := filepath.Base(os.Getenv("SHELL"))
			if len(args) == 1 {
				shell = args[0]
			}
			dir, err := completionDir(shell)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			for _, name := range []string{"sesame", "sm"} {
				var buf bytes.Buffer
				if err := writeCompletion(newRoot(name), shell, &buf); err != nil {
					return err
				}
				filename := name
				switch shell {
				case "fish":
					filename += ".fish"
				case "zsh":
					filename = "_" + filename
				}
				path := filepath.Join(dir, filename)
				if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), path)
			}
			if shell == "zsh" {
				fmt.Fprintf(cmd.OutOrStdout(), "ensure %s is in fpath before compinit\n", dir)
			}
			return nil
		},
	})
	return cmd
}

func writeCompletion(root *cobra.Command, shell string, out io.Writer) error {
	switch shell {
	case "bash":
		return root.GenBashCompletionV2(out, true)
	case "zsh":
		return root.GenZshCompletion(out)
	case "fish":
		return root.GenFishCompletion(out, true)
	case "powershell":
		return root.GenPowerShellCompletionWithDesc(out)
	default:
		return fmt.Errorf("unsupported shell %q: use bash, zsh, or fish", shell)
	}
}

func completionDir(shell string) (string, error) {
	var base, remainder string
	switch shell {
	case "fish":
		base = envOr("XDG_CONFIG_HOME", ".config")
		remainder = filepath.Join("fish", "completions")
	case "bash":
		base = envOr("XDG_DATA_HOME", filepath.Join(".local", "share"))
		remainder = filepath.Join("bash-completion", "completions")
	case "zsh":
		base = envOr("XDG_DATA_HOME", filepath.Join(".local", "share"))
		remainder = filepath.Join("zsh", "site-functions")
	default:
		return "", fmt.Errorf("unsupported shell %q: use bash, zsh, or fish", shell)
	}
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, base)
	}
	return filepath.Join(base, remainder), nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// writeSecret writes the raw value. On a terminal only, add a trailing newline
// so the shell prompt does not indicate a missing final newline; pipes and
// redirections still receive the exact stored bytes.
func writeSecret(out io.Writer, value []byte, terminal bool) error {
	if _, err := out.Write(value); err != nil {
		return err
	}
	if terminal && len(value) > 0 && value[len(value)-1] != '\n' {
		_, err := io.WriteString(out, "\n")
		return err
	}
	return nil
}

func readSecret(name string) ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "Paste secret for %q (hidden, Enter to finish): ", name)
		value, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return value, err
	}
	return io.ReadAll(os.Stdin)
}

// runPostStore notifies an optional dotfiles manager. The hook is a shell
// command; the stored path is appended and also exposed as SESAME_PATH.
func runPostStore(path, name string, stdout, stderr io.Writer) {
	hook := os.Getenv("SESAME_POST_STORE")
	if hook == "" {
		return
	}
	cmd := exec.Command("sh", "-c", hook+` "$SESAME_PATH"`)
	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "SESAME_PATH=") || strings.HasPrefix(entry, "SESAME_NAME=") {
			continue
		}
		env = append(env, entry)
	}
	cmd.Env = append(env, "SESAME_PATH="+path, "SESAME_NAME="+name)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "warning: post-store hook failed: %v\n", err)
	}
}

func completeNames(v vault.Vault) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		names, err := v.Names()
		if err != nil {
			return nil, cobra.ShellCompDirectiveError
		}
		out := make([]string, 0, len(names))
		for _, name := range names {
			if strings.HasPrefix(name, toComplete) {
				out = append(out, name)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// shQuote single-quotes a value for POSIX shells and fish.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
