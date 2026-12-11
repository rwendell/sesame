package main

import (
	"bytes"
	"strings"
	"testing"
)

func runRoot(t *testing.T, v vault, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv("SECRETS_DIR", v.dir)
	t.Setenv("AGE_IDENTITY", v.identity)
	t.Setenv("AGE_RECIPIENT", v.recipient)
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
		lf          bool
		want        string
		cr, removed int
	}{
		{"secret", false, "secret", 0, 0},
		{"secret\n", false, "secret\n", 0, 0},
		{"secret\r", false, "secret", 1, 0},
		{"secret\r\n", false, "secret\n", 1, 0},
		{"secret\r\r\n", false, "secret\n", 2, 0},
		{"secret\r\n\n", false, "secret\n\n", 1, 0},
		{"secret\r\n", true, "secret", 1, 1},
		{"secret\n\n", true, "secret", 0, 2},
		{"secret\r\n\n", true, "secret", 1, 2},
	}
	for _, tc := range cases {
		got, cr, removed := trimTrailingLineEndings([]byte(tc.in), tc.lf)
		if string(got) != tc.want || cr != tc.cr || removed != tc.removed {
			t.Errorf("trimTrailingLineEndings(%q, %v) = %q, %d, %d; want %q, %d, %d",
				tc.in, tc.lf, got, cr, removed, tc.want, tc.cr, tc.removed)
		}
	}
}

func TestCleanTrimsTrailingCR(t *testing.T) {
	v := newTestVault(t)
	if err := v.store("token", []byte("secret\r\n")); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runRoot(t, v, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	if !strings.Contains(stdout, "cleaned token: removed 1 CR, 0 LF") {
		t.Fatalf("stdout = %q", stdout)
	}

	got, err := v.get("token")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret\n" {
		t.Fatalf("value = %q, want %q", got, "secret\n")
	}
}

func TestCleanWithLF(t *testing.T) {
	v := newTestVault(t)
	if err := v.store("token", []byte("secret\r\n")); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := runRoot(t, v, "clean", "--lf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "cleaned token: removed 1 CR, 1 LF") {
		t.Fatalf("stdout = %q", stdout)
	}

	got, err := v.get("token")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret" {
		t.Fatalf("value = %q, want %q", got, "secret")
	}
}

func TestCleanDryRunDoesNotWrite(t *testing.T) {
	v := newTestVault(t)
	if err := v.store("token", []byte("secret\r")); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := runRoot(t, v, "clean", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "would clean token: removed 1 CR, 0 LF") {
		t.Fatalf("stdout = %q", stdout)
	}

	got, err := v.get("token")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret\r" {
		t.Fatalf("dry run changed value to %q", got)
	}
}

func TestCleanLFKeepsPEMFinalNewline(t *testing.T) {
	v := newTestVault(t)
	pem := []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	if err := v.store("key", pem); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runRoot(t, v, "clean", "--lf")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	if !strings.Contains(stdout, "0 secret(s) cleaned") {
		t.Fatalf("stdout = %q", stdout)
	}

	got, err := v.get("key")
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
	if err := v.store("blob", value); err != nil {
		t.Fatal(err)
	}

	_, stderr, err := runRoot(t, v, "clean")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "skipped blob: binary value") {
		t.Fatalf("stderr = %q", stderr)
	}

	got, err := v.get("blob")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, value) {
		t.Fatalf("binary value changed to %v", got)
	}
}
