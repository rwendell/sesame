package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/spf13/cobra"
)

func newTestVault(t *testing.T) vault {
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
	return vault{
		dir:       filepath.Join(dir, "secrets"),
		identity:  identityPath,
		recipient: identity.Recipient().String(),
	}
}

func TestStoreGetRoundTrip(t *testing.T) {
	v := newTestVault(t)
	value := []byte("hunter2\n")

	if err := v.store("test-token", value); err != nil {
		t.Fatal(err)
	}
	got, err := v.get("test-token")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("got %q, want %q", got, value)
	}

	info, err := os.Stat(v.path("test-token"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file mode = %o, want 600", perm)
	}
}

func TestStoreDerivesRecipient(t *testing.T) {
	v := newTestVault(t)
	v.recipient = ""

	if err := v.store("derived", []byte("value")); err != nil {
		t.Fatal(err)
	}
	got, err := v.get("derived")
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

func TestPostStoreHook(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "hook-arg")
	script := filepath.Join(dir, "hook.sh")
	body := "#!/bin/sh\nprintf '%s' \"$1\" > " + shQuote(target) + "\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SESAME_POST_STORE", shQuote(script))

	path := filepath.Join(dir, "secret.age")
	var stderr bytes.Buffer
	runPostStore(path, "secret", io.Discard, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != path {
		t.Fatalf("hook arg = %q, want %q", got, path)
	}
}

func TestPostStoreHookFailureWarns(t *testing.T) {
	t.Setenv("SESAME_POST_STORE", "false")
	var stderr bytes.Buffer
	runPostStore("path", "name", io.Discard, &stderr)
	if !strings.Contains(stderr.String(), "warning: post-store hook failed") {
		t.Fatalf("stderr = %q, want warning", stderr.String())
	}
}

func TestNamesSortedAndIgnoresOtherFiles(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"zebra", "alpha", "middle"} {
		if err := v.store(name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v.dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	names, err := v.names()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpha", "middle", "zebra"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

func TestStoreRejectsInvalidName(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"", "bad/name", "bad name", "../escape"} {
		if err := v.store(name, []byte("x")); err == nil {
			t.Errorf("store(%q) succeeded, want error", name)
		}
	}
}

func TestGetMissing(t *testing.T) {
	v := newTestVault(t)
	if _, err := v.get("missing"); err == nil {
		t.Fatal("get(missing) succeeded, want error")
	}
	if _, err := v.get("../escape"); err == nil {
		t.Fatal("get(../escape) succeeded, want error")
	}
}

func TestCompleteNames(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"openrouter-key", "openrouter-old", "supermemory-apikey"} {
		if err := v.store(name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}

	got, directive := completeNames(v)(nil, nil, "open")
	if directive != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("directive = %v", directive)
	}
	want := []string{"openrouter-key", "openrouter-old"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestEnvOutput(t *testing.T) {
	v := newTestVault(t)
	t.Setenv("SECRETS_DIR", v.dir)
	t.Setenv("AGE_IDENTITY", v.identity)
	t.Setenv("AGE_RECIPIENT", v.recipient)

	if err := v.store("openrouter-key", []byte("sk-test\n")); err != nil {
		t.Fatal(err)
	}

	root := newRoot("sesame")
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"env"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}

	want := "export OPENROUTER_API_KEY='sk-test'\n"
	if out.String() != want {
		t.Fatalf("env output = %q, want %q", out.String(), want)
	}
}

func TestShQuote(t *testing.T) {
	cases := map[string]string{
		"abc":   "'abc'",
		"a'b":   `'a'\''b'`,
		"a b\n": "'a b\n'",
	}
	for in, want := range cases {
		if got := shQuote(in); got != want {
			t.Errorf("shQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
