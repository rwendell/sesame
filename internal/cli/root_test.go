package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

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

func TestCompleteNames(t *testing.T) {
	v := newTestVault(t)
	for _, name := range []string{"openrouter-key", "openrouter-old", "supermemory-apikey"} {
		if err := v.Store(name, []byte("x")); err != nil {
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
	if err := v.Store("openrouter-key", []byte("sk-test\n")); err != nil {
		t.Fatal(err)
	}

	envFile := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(envFile, []byte("openrouter-key=OPENROUTER_API_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SESAME_ENV_FILE", envFile)

	stdout, stderr, err := runRoot(t, v, "env")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	want := "export OPENROUTER_API_KEY='sk-test'\n"
	if stdout != want {
		t.Fatalf("env output = %q, want %q", stdout, want)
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

func TestWriteSecretTerminalNewline(t *testing.T) {
	cases := []struct {
		name     string
		value    string
		terminal bool
		want     string
	}{
		{"terminal adds newline", "secret", true, "secret\n"},
		{"terminal keeps existing newline", "secret\n", true, "secret\n"},
		{"non-terminal preserves bytes", "secret", false, "secret"},
		{"non-terminal keeps trailing CRLF", "secret\r\n", false, "secret\r\n"},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		if err := writeSecret(&out, []byte(tc.value), tc.terminal); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if out.String() != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, out.String(), tc.want)
		}
	}
}

func TestInstallAliasBeside(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "sesame")
	if err := os.WriteFile(exe, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	installAliasBeside(exe)
	target, err := os.Readlink(filepath.Join(dir, "sm"))
	if err != nil {
		t.Fatal(err)
	}
	if target != "sesame" {
		t.Fatalf("sm target = %q, want sesame", target)
	}

	// An existing sm is left alone.
	other := filepath.Join(t.TempDir(), "sesame")
	otherDir := filepath.Dir(other)
	if err := os.WriteFile(other, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherDir, "sm"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	installAliasBeside(other)
	got, err := os.ReadFile(filepath.Join(otherDir, "sm"))
	if err != nil || string(got) != "keep" {
		t.Fatalf("existing sm changed: %q, %v", got, err)
	}
}

func TestListAlias(t *testing.T) {
	v := newTestVault(t)
	if err := v.Store("alpha", []byte("x")); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := runRoot(t, v, "ls")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "alpha\n" {
		t.Fatalf("ls output = %q, want alpha", stdout)
	}
}

func TestVersion(t *testing.T) {
	stdout, _, err := runRoot(t, newTestVault(t), "--version")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "sesame version") {
		t.Fatalf("version output = %q", stdout)
	}
}
