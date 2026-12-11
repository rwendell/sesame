package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Known vault entries that become environment variables. Names that are not
// present in a vault are skipped, so one binary works for the personal and lab
// vaults.
var envVars = map[string]string{
	"openrouter-key":       "OPENROUTER_API_KEY",
	"supermemory-apikey":   "SUPERMEMORY_API_KEY",
	"infinitebacklog-user": "IB_USERNAME",
	"infinitebacklog-pass": "IB_PASSWORD",
}

func main() {
	name := invokedName()
	if err := newRoot(name).Execute(); err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		os.Exit(1)
	}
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
	v := defaultVault()

	root := &cobra.Command{
		Use:           name,
		Short:         "Age-encrypted secrets for the shell",
		SilenceUsage:  true,
		SilenceErrors: true,
		Long: `Manage the age-encrypted vault in ~/.secrets.

Secrets are one file per name (<name>.age). The vault directory, age identity
and recipient can be overridden with SECRETS_DIR, AGE_IDENTITY and
AGE_RECIPIENT.`,
	}

	list := &cobra.Command{
		Use:               "list",
		Aliases:           []string{"ls"},
		Short:             "List secret names",
		Args:              cobra.NoArgs,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := v.ensureDir(); err != nil {
				return err
			}
			names, err := v.names()
			if err != nil {
				return err
			}
			for _, name := range names {
				fmt.Fprintln(cmd.OutOrStdout(), name)
			}
			return nil
		},
	}

	get := &cobra.Command{
		Use:               "get <name>",
		Short:             "Decrypt a secret to stdout",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeNames(v),
		RunE: func(cmd *cobra.Command, args []string) error {
			value, err := v.get(args[0])
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("secret %q not found; run `%s list`", args[0], cmd.Root().Name())
			}
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(value)
			return err
		},
	}

	store := &cobra.Command{
		Use:               "store <name>",
		Short:             "Encrypt a secret from stdin or a hidden prompt",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeNames(v),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !nameRE.MatchString(name) {
				return fmt.Errorf("invalid name %q: use letters, numbers, dot, underscore or dash", name)
			}
			value, err := readSecret(name)
			if err != nil {
				return err
			}
			if len(value) == 0 {
				return errors.New("empty secret, aborting")
			}
			if err := v.store(name, value); err != nil {
				return err
			}

			path := v.path(name)
			if _, err := exec.LookPath("chezmoi"); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: chezmoi not found; %s not added to the source state\n", path)
			} else if out, err := exec.Command("chezmoi", "add", path).CombinedOutput(); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not add %s to the chezmoi source state: %v: %s\n",
					path, err, strings.TrimSpace(string(out)))
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Stored encrypted: %s\n", path)
			return nil
		},
	}

	env := &cobra.Command{
		Use:               "env [filter]",
		Short:             "Print export statements for known keys",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completeNames(v),
		RunE: func(cmd *cobra.Command, args []string) error {
			filter := ""
			if len(args) == 1 {
				filter = args[0]
			}
			names, err := v.names()
			if err != nil {
				return err
			}
			for _, name := range names {
				varName, ok := envVars[name]
				if !ok || (filter != "" && !strings.Contains(name, filter)) {
					continue
				}
				value, err := v.get(name)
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
			value, err := v.get(args[0])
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

	root.AddCommand(list, get, store, env, pushGH)
	return root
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

func completeNames(v vault) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		names, err := v.names()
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
