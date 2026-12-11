package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadEnvMap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	content := "# comment\n\nopenrouter-key=OPENROUTER_API_KEY\n  token = GITHUB_TOKEN  \n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SESAME_ENV_FILE", path)

	got, err := loadEnvMap()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"openrouter-key": "OPENROUTER_API_KEY",
		"token":          "GITHUB_TOKEN",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mappings = %v, want %v", got, want)
	}
}

func TestLoadEnvMapMissing(t *testing.T) {
	t.Setenv("SESAME_ENV_FILE", filepath.Join(t.TempDir(), "missing"))

	got, err := loadEnvMap()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("mappings = %v, want empty", got)
	}
}

func TestLoadEnvMapInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte("token=not-a-var\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SESAME_ENV_FILE", path)

	_, err := loadEnvMap()
	if err == nil {
		t.Fatal("loadEnvMap succeeded, want error")
	}
	if !strings.Contains(err.Error(), "invalid environment variable") {
		t.Fatalf("error = %v", err)
	}
}
