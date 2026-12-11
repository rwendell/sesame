package cli

import (
	"bytes"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/rwendell/sesame/internal/vault"
)

func newCleanCmd(v vault.Vault) *cobra.Command {
	var dryRun bool
	var verbose bool

	cmd := &cobra.Command{
		Use:               "clean [name...]",
		Short:             "Strip trailing CR/LF from text secrets",
		Args:              cobra.ArbitraryArgs,
		ValidArgsFunction: completeNames(v),
		Long: `Remove trailing carriage returns and newlines from text secrets.

With no names, every secret in the vault is checked. Binary values are skipped,
and PEM keys/certificates keep one trailing newline. Changes are re-encrypted in
place and the post-store hook runs for each changed secret.

Nothing is printed by default. Pass -v to list each changed secret, or --dry-run
to preview without writing.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			names := args
			if len(names) == 0 {
				var err error
				names, err = v.Names()
				if err != nil {
					return err
				}
			}

			show := verbose || dryRun
			changed := 0
			failed := false
			for _, name := range names {
				value, err := v.Get(name)
				if err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %v\n", name, err)
					failed = true
					continue
				}

				trimmed, removedCR, removedLF := trimTrailingLineEndings(value, !looksLikePEM(value))
				if len(trimmed) == len(value) {
					continue
				}
				if bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
					if show {
						fmt.Fprintf(cmd.ErrOrStderr(), "skipped %s: binary value\n", name)
					}
					continue
				}
				if len(trimmed) == 0 {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: empty after trimming, skipped\n", name)
					failed = true
					continue
				}

				if show {
					verb := "cleaned"
					if dryRun {
						verb = "would clean"
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s %s: removed %d CR, %d LF\n",
						verb, name, removedCR, removedLF)
				}
				changed++
				if dryRun {
					continue
				}
				if err := v.Store(name, trimmed); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %v\n", name, err)
					failed = true
					continue
				}
				runPostStore(v.Path(name), name, cmd.OutOrStdout(), cmd.ErrOrStderr())
			}

			if show {
				if dryRun {
					fmt.Fprintf(cmd.OutOrStdout(), "%d secret(s) would be cleaned\n", changed)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "%d secret(s) cleaned\n", changed)
				}
			}
			if failed {
				return errors.New("some secrets could not be cleaned")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "report changes without writing")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "show each changed secret")
	return cmd
}

func looksLikePEM(value []byte) bool {
	return bytes.HasPrefix(value, []byte("-----BEGIN ")) && bytes.Contains(value, []byte("-----END "))
}

// trimTrailingLineEndings removes the trailing CR/LF run. When stripLF is false,
// newlines are kept because some key formats require a final newline.
func trimTrailingLineEndings(value []byte, stripLF bool) (trimmed []byte, cr, lf int) {
	cut := len(value)
	for cut > 0 && (value[cut-1] == '\r' || value[cut-1] == '\n') {
		cut--
	}
	tail := value[cut:]
	cr = bytes.Count(tail, []byte("\r"))
	lf = bytes.Count(tail, []byte("\n"))
	if stripLF {
		return value[:cut], cr, lf
	}

	cleanedTail := bytes.ReplaceAll(tail, []byte("\r"), nil)
	trimmed = make([]byte, 0, cut+len(cleanedTail))
	trimmed = append(trimmed, value[:cut]...)
	trimmed = append(trimmed, cleanedTail...)
	return trimmed, cr, 0
}
