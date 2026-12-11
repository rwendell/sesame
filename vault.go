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

// The vault recipient is public material; the identity stays in the chezmoi
// key file (or AGE_IDENTITY).
const defaultRecipient = "age1wxg0pzhfc478h4stkcnm0ly5nv7976yd7c4nd3gu0ajm0pxdnu4scah2uv"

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
	identity := os.Getenv("AGE_IDENTITY")
	if identity == "" {
		identity = filepath.Join(home, ".config", "chezmoi", "key.txt")
	}
	recipient := os.Getenv("AGE_RECIPIENT")
	if recipient == "" {
		recipient = defaultRecipient
	}
	return vault{dir: dir, identity: identity, recipient: recipient}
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
	recipient, err := age.ParseX25519Recipient(v.recipient)
	if err != nil {
		return fmt.Errorf("age recipient: %w", err)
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
