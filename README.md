# sesame

[![Go Reference](https://pkg.go.dev/badge/github.com/rwendell/sesame.svg)](https://pkg.go.dev/github.com/rwendell/sesame)

Age-encrypted secrets for the shell, with prefix-aware completion. `sesame` is
the full command; `sm` is an optional short alias.

## Features

- age encryption in-process: plaintext never touches disk
- hidden prompt, or pipe a value in
- secret-name completion for `get`, `store`, `env`, `push-gh`, and `clean`
- optional post-store hook for chezmoi, yadm, git, or any other manager
- `push-gh` sends a secret to GitHub Actions without printing it
- `clean` removes trailing carriage returns and newlines

## Install

Prebuilt binaries for Linux and macOS (amd64 and arm64) are attached to each
[release](https://github.com/rwendell/sesame/releases). Unpack the archive and
put `sesame` on your `PATH`; `sm` is an optional short symlink.

With Go 1.22 or newer:

```bash
go install github.com/rwendell/sesame@latest

# Optional short alias (use $(go env GOBIN)/sesame if GOBIN is set):
ln -sf "$(go env GOPATH)/bin/sesame" ~/.local/bin/sm
```

From source:

```bash
git clone https://github.com/rwendell/sesame
cd sesame
mise install
mise run build
```

Shell completion:

```bash
sesame completion install        # detect the shell
sesame completion install fish   # or bash, zsh
```

This installs completions for both `sesame` and `sm`. To print a script instead,
use `sesame completion bash|zsh|fish|powershell`; see `sesame completion --help`.

## Commands

```bash
sm list                         # list secret names (alias: sm ls)
sm list -l                      # include mode, ciphertext size, and mtime
sm get github-token             # decrypt to stdout
sm store my-token               # hidden prompt, or pipe the value in
sm env                          # export statements for mapped keys
sm env github                   # filter by secret name
sm push-gh my-token MY_TOKEN --repo owner/repo
sm clean --dry-run              # show trailing CR/LF removals
sm clean -v                     # strip and list each changed secret
sm clean                        # strip, silent
sm --version
```

`get`, `store`, `env`, `clean`, and the first argument of `push-gh` complete
from the vault, filtered by prefix.

## Vault

The vault is just a directory of age files, so it works with any dotfile
manager or none at all.

Defaults:

- vault: `~/.secrets/<name>.age`
- identity: `AGE_IDENTITY`, then `SOPS_AGE_KEY_FILE`, then the first existing
  file in `~/.config/age/keys.txt`, `~/.config/chezmoi/key.txt`, and
  `~/.config/sops/age/keys.txt`
- recipient: `AGE_RECIPIENT`, otherwise derived from the X25519 identity

Override with `SECRETS_DIR`, `AGE_IDENTITY`, and `AGE_RECIPIENT`. If you do not
have an age identity yet, create one with:

```bash
age-keygen -o ~/.config/age/keys.txt
```

Keep the identity private and backed up; it is the only way to read the vault.

## Env exports

`sm env` only exports names listed in a mapping file. Create
`~/.config/sesame/env` (or set `SESAME_ENV_FILE`):

```text
# secret-name=ENV_VAR
github-token=GITHUB_TOKEN
openrouter-key=OPENROUTER_API_KEY
```

Then:

```bash
eval "$(sm env)"            # all mapped keys
eval "$(sm env github)"     # names containing "github"
```

A missing mapping file simply means nothing is exported.

## Dotfile managers

`store` only writes the ciphertext. To let your manager track it, set
`SESAME_POST_STORE` to a shell command. The stored path is appended to the
command and also exported as `$SESAME_PATH`; `$SESAME_NAME` holds the vault
name.

```bash
export SESAME_POST_STORE='chezmoi add'
export SESAME_POST_STORE='yadm add'
export SESAME_POST_STORE='git -C ~/.secrets add'
```

The hook runs after each successful `store` and for each secret changed by
`clean`. A hook failure is a warning, not a failed store, because the secret is
already written.

## clean

`clean` removes trailing carriage returns and newlines from text secrets. It is
silent by default; `-v` lists each changed secret and `--dry-run` previews
without writing. Binary values are skipped, and PEM keys and certificates keep
one trailing newline.

Changed secrets are re-encrypted with the configured recipient. If your vault
uses multiple recipients, `clean` will not preserve the others.

## Security

- The age identity file is the key to the vault. Keep it `0600` and backed up.
- `SESAME_POST_STORE` executes a shell command. Only set it to a trusted value.
- `push-gh` passes the secret on stdin, not in the command line.
- `clean` rewrites ciphertext; use `--dry-run` first if you are unsure.
- `store` writes atomically with `0600` permissions and never writes plaintext
  to disk.

## Platform

Linux, macOS, and WSL with a Unix shell. The optional post-store hook uses
`sh`, so native Windows is not supported.

## Development

```bash
mise install
mise run check      # formatting, vet, tests
mise run build      # bin/sesame
```

## License

MIT
