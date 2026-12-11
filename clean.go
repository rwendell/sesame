package main

import (
	"bytes"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

func newCleanCmd(v vault) *cobra.Command {
	var dryRun bool
	var stripLF bool

	cmd := &cobra.Command{
		Use:               "clean [name...]",
		Short:             "Strip trailing carriage returns from text secrets",
		Args:              cobra.ArbitraryArgs,
		ValidArgsFunction: completeNames(v),
		Long: `Remove trailing carriage returns from text secrets.

With no names, every secret in the vault is checked. Binary values are skipped.
Changes are re-encrypted in place and the post-store hook runs for each changed
secret. Use --dry-run to see what would change without writing.

Trailing newlines are preserved by default because some keys require one. Pass
--lf to strip those too; PEM keys and certificates keep one newline.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			names := args
			if len(names) == 0 {
				var err error
				names, err = v.names()
				if err != nil {
					return err
				}
			}

			changed := 0
			failed := false
			for _, name := range names {
				value, err := v.get(name)
				if err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %v\n", name, err)
					failed = true
					continue
				}

				trimmed, removedCR, removedLF := trimTrailingLineEndings(value, stripLF && !looksLikePEM(value))
				if len(trimmed) == len(value) {
					continue
				}
				if bytes.IndexByte(value, 0) >= 0 || !utf8.Valid(value) {
					fmt.Fprintf(cmd.ErrOrStderr(), "skipped %s: binary value\n", name)
					continue
				}
				if len(trimmed) == 0 {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: empty after trimming, skipped\n", name)
					failed = true
					continue
				}

				verb := "cleaned"
				if dryRun {
					verb = "would clean"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s: removed %d CR, %d LF\n",
					verb, name, removedCR, removedLF)
				changed++
				if dryRun {
					continue
				}
				if err := v.store(name, trimmed); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %v\n", name, err)
					failed = true
					continue
				}
				runPostStore(v.path(name), name, cmd.OutOrStdout(), cmd.ErrOrStderr())
			}

			if dryRun {
				fmt.Fprintf(cmd.OutOrStdout(), "%d secret(s) would be cleaned\n", changed)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "%d secret(s) cleaned\n", changed)
			}
			if failed {
				return errors.New("some secrets could not be cleaned")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "report changes without writing")
	cmd.Flags().BoolVar(&stripLF, "lf", false, "also strip trailing newlines (PEM keys keep one)")
	return cmd
}

func looksLikePEM(value []byte) bool {
	return bytes.HasPrefix(value, []byte("-----BEGIN ")) && bytes.Contains(value, []byte("-----END "))
}

// trimTrailingLineEndings removes CRs from the trailing CR/LF run. Newlines are
// kept unless stripLF is set, because some key formats require a final newline.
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
