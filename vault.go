package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"filippo.io/age"
)

// The vault below is deliberately manager-agnostic: it is just a directory of
// age files. Identity discovery knows a few common locations, and syncing to a
// dotfiles manager is an optional post-store hook.

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

type vault struct {
	dir       string
	identity  string
	recipient string
}

func defaultVault() vault {
	home, _ := os.UserHomeDir()
	dir := os.Getenv("SECRETS_DIR")
	if dir == "" {
		dir = filepath.Join(home, ".secrets")
	}
	return vault{
		dir:       dir,
		identity:  resolveIdentity(home),
		recipient: os.Getenv("AGE_RECIPIENT"),
	}
}

// resolveIdentity returns the first explicitly configured identity, then the
// first common age identity file that exists. The final fallback is the
// conventional age location so the error message points somewhere useful.
func resolveIdentity(home string) string {
	if path := os.Getenv("AGE_IDENTITY"); path != "" {
		return path
	}
	if path := os.Getenv("SOPS_AGE_KEY_FILE"); path != "" {
		return path
	}
	candidates := []string{
		filepath.Join(home, ".config", "age", "keys.txt"),
		filepath.Join(home, ".config", "chezmoi", "key.txt"),
		filepath.Join(home, ".config", "sops", "age", "keys.txt"),
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return candidates[0]
}

func (v vault) path(name string) string {
	return filepath.Join(v.dir, name+".age")
}

func (v vault) ensureDir() error {
	if err := os.MkdirAll(v.dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(v.dir, 0o700)
}

// names returns the secret names in the vault, sorted. A missing vault is an
// empty vault, so completion works before the first secret is stored.
func (v vault) names() ([]string, error) {
	entries, err := os.ReadDir(v.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".age") {
			continue
		}
		names = append(names, strings.TrimSuffix(name, ".age"))
	}
	sort.Strings(names)
	return names, nil
}

func (v vault) identities() ([]age.Identity, error) {
	f, err := os.Open(v.identity)
	if err != nil {
		return nil, fmt.Errorf("age identity: %w", err)
	}
	defer f.Close()

	identities, err := age.ParseIdentities(f)
	if err != nil {
		return nil, fmt.Errorf("age identity %s: %w", v.identity, err)
	}
	if len(identities) == 0 {
		return nil, fmt.Errorf("age identity %s contains no identities", v.identity)
	}
	return identities, nil
}

// encryptionRecipient uses AGE_RECIPIENT when set, otherwise derives the
// recipient from the local identity so one config works for both reading and
// writing.
func (v vault) encryptionRecipient() (age.Recipient, error) {
	if v.recipient != "" {
		recipient, err := age.ParseX25519Recipient(v.recipient)
		if err != nil {
			return nil, fmt.Errorf("AGE_RECIPIENT: %w", err)
		}
		return recipient, nil
	}
	identities, err := v.identities()
	if err != nil {
		return nil, err
	}
	for _, identity := range identities {
		if x25519, ok := identity.(*age.X25519Identity); ok {
			return x25519.Recipient(), nil
		}
	}
	return nil, errors.New("no recipient: set AGE_RECIPIENT or use an X25519 age identity")
}

func (v vault) get(name string) ([]byte, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("invalid name %q: use letters, numbers, dot, underscore or dash", name)
	}
	f, err := os.Open(v.path(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	identities, err := v.identities()
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(f, identities...)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", name, err)
	}
	value, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", name, err)
	}
	return value, nil
}

// store encrypts value and moves it into place atomically. Plaintext stays in
// memory; only ciphertext is written to disk.
func (v vault) store(name string, value []byte) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid name %q: use letters, numbers, dot, underscore or dash", name)
	}
	if err := v.ensureDir(); err != nil {
		return err
	}
	recipient, err := v.encryptionRecipient()
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(v.dir, "."+name+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	moved := false
	defer func() {
		if !moved {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	w, err := age.Encrypt(tmp, recipient)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := w.Write(value); err != nil {
		_ = w.Close()
		_ = tmp.Close()
		return err
	}
	if err := w.Close(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, v.path(name)); err != nil {
		return err
	}
	moved = true
	return os.Chmod(v.path(name), 0o600)
}

// shQuote single-quotes a value for POSIX shells and fish.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
