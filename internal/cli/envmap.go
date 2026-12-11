package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rwendell/sesame/internal/vault"
)

var envVarRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// loadEnvMap reads secret-name=ENV_VAR lines from SESAME_ENV_FILE, or from
// $XDG_CONFIG_HOME/sesame/env. A missing file means no exports.
func loadEnvMap() (map[string]string, error) {
	path := os.Getenv("SESAME_ENV_FILE")
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "sesame", "env")
	}

	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	mappings := map[string]string{}
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, envName, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected secret-name=ENV_VAR", path, lineNo)
		}
		name = strings.TrimSpace(name)
		envName = strings.TrimSpace(envName)
		if !vault.ValidName(name) {
			return nil, fmt.Errorf("%s:%d: invalid secret name %q", path, lineNo, name)
		}
		if !envVarRE.MatchString(envName) {
			return nil, fmt.Errorf("%s:%d: invalid environment variable %q", path, lineNo, envName)
		}
		mappings[name] = envName
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return mappings, nil
}
