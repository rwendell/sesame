package vault

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
)

// The vault is deliberately manager-agnostic: it is just a directory of age
// files. Identity discovery knows a few common locations, and syncing to a
// dotfiles manager is an optional post-store hook in the CLI.

var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Vault is a directory of age-encrypted secret files.
type Vault struct {
	Dir       string
	Identity  string
	Recipient string
}

// Default returns the vault configured by the environment and common identity
// locations.
func Default() Vault {
	home, _ := os.UserHomeDir()
	dir := os.Getenv("SECRETS_DIR")
	if dir == "" {
		dir = filepath.Join(home, ".secrets")
	}
	return Vault{
		Dir:       dir,
		Identity:  resolveIdentity(home),
		Recipient: os.Getenv("AGE_RECIPIENT"),
	}
}

// ValidName reports whether name is a safe secret name.
func ValidName(name string) bool {
	return nameRE.MatchString(name)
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

// Path returns the ciphertext path for name.
func (v Vault) Path(name string) string {
	return filepath.Join(v.Dir, name+".age")
}

// EnsureDir creates the vault directory with owner-only permissions.
func (v Vault) EnsureDir() error {
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(v.Dir, 0o700)
}

// Names returns the secret names in the vault, sorted. A missing vault is an
// empty vault, so completion works before the first secret is stored.
func (v Vault) Names() ([]string, error) {
	entries, err := os.ReadDir(v.Dir)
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

// Entry describes a secret ciphertext file without decrypting it.
type Entry struct {
	Name    string
	Mode    os.FileMode
	Size    int64
	ModTime time.Time
}

// Entries returns metadata for each secret in the vault, sorted by name. A
// missing vault is an empty vault.
func (v Vault) Entries() ([]Entry, error) {
	entries, err := os.ReadDir(v.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".age") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		out = append(out, Entry{
			Name:    strings.TrimSuffix(name, ".age"),
			Mode:    info.Mode(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (v Vault) identities() ([]age.Identity, error) {
	f, err := os.Open(v.Identity)
	if err != nil {
		return nil, fmt.Errorf("age identity: %w", err)
	}
	defer f.Close()

	identities, err := age.ParseIdentities(f)
	if err != nil {
		return nil, fmt.Errorf("age identity %s: %w", v.Identity, err)
	}
	if len(identities) == 0 {
		return nil, fmt.Errorf("age identity %s contains no identities", v.Identity)
	}
	return identities, nil
}

// encryptionRecipient uses Recipient when set, otherwise derives the recipient
// from the local identity so one config works for both reading and writing.
func (v Vault) encryptionRecipient() (age.Recipient, error) {
	if v.Recipient != "" {
		recipient, err := age.ParseX25519Recipient(v.Recipient)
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

// Get decrypts a secret.
func (v Vault) Get(name string) ([]byte, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("invalid name %q: use letters, numbers, dot, underscore or dash", name)
	}
	f, err := os.Open(v.Path(name))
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

// Store encrypts value and moves it into place atomically. Plaintext stays in
// memory; only ciphertext is written to disk.
func (v Vault) Store(name string, value []byte) error {
	if !ValidName(name) {
		return fmt.Errorf("invalid name %q: use letters, numbers, dot, underscore or dash", name)
	}
	if err := v.EnsureDir(); err != nil {
		return err
	}
	recipient, err := v.encryptionRecipient()
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(v.Dir, "."+name+".*.tmp")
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
	if err := os.Rename(tmpName, v.Path(name)); err != nil {
		return err
	}
	moved = true
	return os.Chmod(v.Path(name), 0o600)
}
