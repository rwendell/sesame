package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"filippo.io/age"
)

func newTestVault(t *testing.T) Vault {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	identityPath := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(identityPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Vault{
		Dir:       filepath.Join(dir, "secrets"),
		Identity:  identityPath,
		Recipient: identity.Recipient().String(),
	}
}

func TestStoreGetRoundTrip(t *testing.T) {
	v := newTestVault(t)
	value := []byte("hunter2\n")

	if err := v.Store("test-token", value); err != nil {
		t.Fatal(err)
	}
	got, err := v.Get("test-token")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("got %q, want %q", got, value)
	}

	info, err := os.Stat(v.Path("test-token"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file mode = %o, want 600", perm)
	}
}

func TestStoreDerivesRecipient(t *testing.T) {
	v := newTestVault(t)
	v.Recipient = ""

	if err := v.Store("derived", []byte("value")); err != nil {
		t.Fatal(err)
	}
	got, err := v.Get("derived")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "value" {
		t.Fatalf("got %q, want %q", got, "value")
	}
}

func TestResolveIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AGE_IDENTITY", "")
	t.Setenv("SOPS_AGE_KEY_FILE", "")

	want := filepath.Join(home, ".config", "age", "keys.txt")
	if got := resolveIdentity(home); got != want {
		t.Fatalf("default identity = %q, want %q", got, want)
	}

	chezmoiKey := filepath.Join(home, ".config", "chezmoi", "key.txt")
	if err := os.MkdirAll(filepath.Dir(chezmoiKey), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chezmoiKey, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveIdentity(home); got != chezmoiKey {
		t.Fatalf("chezmoi identity = %q, want %q", got, chezmoiKey)
	}

	t.Setenv("SOPS_AGE_KEY_FILE", "/tmp/sops-key")
	if got := resolveIdentity(home); got != "/tmp/sops-key" {
		t.Fatalf("sops identity = %q, want /tmp/sops-key", got)
	}

	t.Setenv("AGE_IDENTITY", "/tmp/explicit-key")
	if got := resolveIdentity(home); got != "/tmp/explicit-key" {
		t.Fatalf("explicit identity = %q, want /tmp/explicit-key", got)
	}
}

func TestNamesSortedAndIgnoresOtherFiles(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"zebra", "alpha", "middle"} {
		if err := v.Store(name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v.Dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	names, err := v.Names()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpha", "middle", "zebra"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

func TestEntriesSortedWithMetadata(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"zebra", "alpha", "middle"} {
		if err := v.Store(name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v.Dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := v.Entries()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
	wantNames := []string{"alpha", "middle", "zebra"}
	for i, entry := range entries {
		if entry.Name != wantNames[i] {
			t.Fatalf("entry %d name = %q, want %q", i, entry.Name, wantNames[i])
		}
		info, err := os.Stat(v.Path(entry.Name))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Mode != info.Mode() {
			t.Errorf("%s mode = %v, want %v", entry.Name, entry.Mode, info.Mode())
		}
		if entry.Size != info.Size() {
			t.Errorf("%s size = %d, want %d", entry.Name, entry.Size, info.Size())
		}
		if !entry.ModTime.Equal(info.ModTime()) {
			t.Errorf("%s mod time = %v, want %v", entry.Name, entry.ModTime, info.ModTime())
		}
	}
}

func TestStoreRejectsInvalidName(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"", "bad/name", "bad name", "../escape"} {
		if err := v.Store(name, []byte("x")); err == nil {
			t.Errorf("Store(%q) succeeded, want error", name)
		}
	}
}

func TestGetMissing(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.Get("missing"); err == nil {
		t.Fatal("Get(missing) succeeded, want error")
	}
	if _, err := v.Get("../escape"); err == nil {
		t.Fatal("Get(../escape) succeeded, want error")
	}
}
