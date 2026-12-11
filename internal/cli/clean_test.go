package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/rwendell/sesame/internal/vault"
)

func newTestVault(t *testing.T) vault.Vault {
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
	return vault.Vault{
		Dir:       filepath.Join(dir, "secrets"),
		Identity:  identityPath,
		Recipient: identity.Recipient().String(),
	}
}

func runRoot(t *testing.T, v vault.Vault, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv("SECRETS_DIR", v.Dir)
	t.Setenv("AGE_IDENTITY", v.Identity)
	t.Setenv("AGE_RECIPIENT", v.Recipient)
	t.Setenv("SESAME_POST_STORE", "")

	root := newRoot("sesame")
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func TestTrimTrailingLineEndings(t *testing.T) {
	cases := []struct {
		in          string
		stripLF     bool
		want        string
		cr, removed int
	}{
		{"secret", true, "secret", 0, 0},
		{"secret\n", true, "secret", 0, 1},
		{"secret\r", true, "secret", 1, 0},
		{"secret\r\n", true, "secret", 1, 1},
		{"secret\r\r\n", true, "secret", 2, 1},
		{"secret\r\n\n", true, "secret", 1, 2},
		{"secret\r\n", false, "secret\n", 1, 0},
		{"secret\n\n", false, "secret\n\n", 0, 0},
	}
	for _, tc := range cases {
		got, cr, removed := trimTrailingLineEndings([]byte(tc.in), tc.stripLF)
		if string(got) != tc.want || cr != tc.cr || removed != tc.removed {
			t.Errorf("trimTrailingLineEndings(%q, %v) = %q, %d, %d; want %q, %d, %d",
				tc.in, tc.stripLF, got, cr, removed, tc.want, tc.cr, tc.removed)
		}
	}
}

func TestCleanTrimsTrailingCRLF(t *testing.T) {
	v := newTestVault(t)
	if err := v.Store("token", []byte("secret\r\n")); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runRoot(t, v, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}

	got, err := v.Get("token")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret" {
		t.Fatalf("value = %q, want %q", got, "secret")
	}
}

func TestCleanTrimsTrailingLF(t *testing.T) {
	v := newTestVault(t)
	if err := v.Store("token", []byte("secret\n")); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runRoot(t, v, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}

	got, err := v.Get("token")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret" {
		t.Fatalf("value = %q, want %q", got, "secret")
	}
}

func TestCleanVerbose(t *testing.T) {
	v := newTestVault(t)
	if err := v.Store("token", []byte("secret\r\n")); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runRoot(t, v, "clean", "-v")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	if !strings.Contains(stdout, "cleaned token: removed 1 CR, 1 LF") {
		t.Fatalf("stdout = %q", stdout)
	}
	if !strings.Contains(stdout, "1 secret(s) cleaned") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestCleanDryRunDoesNotWrite(t *testing.T) {
	v := newTestVault(t)
	if err := v.Store("token", []byte("secret\r\n")); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := runRoot(t, v, "clean", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "would clean token: removed 1 CR, 1 LF") {
		t.Fatalf("stdout = %q", stdout)
	}

	got, err := v.Get("token")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret\r\n" {
		t.Fatalf("dry run changed value to %q", got)
	}
}

func TestCleanKeepsPEMFinalNewline(t *testing.T) {
	v := newTestVault(t)
	pem := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	if err := v.Store("key", pem); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runRoot(t, v, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}

	got, err := v.Get("key")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pem) {
		t.Fatalf("PEM value changed to %q", got)
	}
}

func TestCleanSkipsBinary(t *testing.T) {
	v := newTestVault(t)
	value := []byte{0, 1, 2, '\r', '\n'}
	if err := v.Store("blob", value); err != nil {
		t.Fatal(err)
	}

	_, stderr, err := runRoot(t, v, "clean", "-v")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "skipped blob: binary value") {
		t.Fatalf("stderr = %q", stderr)
	}

	got, err := v.Get("blob")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("binary value changed to %v", got)
	}
}
