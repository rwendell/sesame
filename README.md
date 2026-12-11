# sesame

Age-encrypted secrets for the shell. `sesame` is the full name; `sm` is the
short alias. One binary replaces `secret-list`, `secret-get`, `secret-store`,
`secret-env` and `secret-push-gh`.

## Commands

```bash
sm list                         # list secret names
sm get github-pat-nvim-sync     # decrypt to stdout
sm store my-token               # hidden prompt, or pipe the value in
sm env                          # export statements for mapped keys
sm env openrouter               # filter by name
sm push-gh my-token MY_TOKEN --repo rwendell/dotfiles
sm clean --dry-run              # show trailing CR removals
sm clean                        # strip trailing CRs from text secrets
sm clean --lf token-name        # also strip trailing newlines
```

`get`, `store`, `env` and the first argument of `push-gh` complete from the
vault, filtered by prefix.

`clean` removes trailing carriage returns from text secrets. It skips binary
values, re-encrypts changed files in place, and runs the post-store hook. Use
`sm clean --dry-run` to preview. `--lf` also strips trailing newlines; PEM keys
and certificates keep one newline because some formats require it.

## Vault

The vault is just a directory of age files, so it works with any dotfile
manager or none at all.

Defaults:

- vault: `~/.secrets/<name>.age`
- identity: `AGE_IDENTITY`, then `SOPS_AGE_KEY_FILE`, then the first existing
  file in `~/.config/age/keys.txt`, `~/.config/chezmoi/key.txt` and
  `~/.config/sops/age/keys.txt`
- recipient: `AGE_RECIPIENT`, otherwise derived from the X25519 identity

Override with `SECRETS_DIR`, `AGE_IDENTITY` and `AGE_RECIPIENT`. `store` uses
the `age` Go library directly, so plaintext never touches disk and no external
`age` binary is needed. If you do not have an age identity yet, create one with
`age-keygen -o ~/.config/age/keys.txt`.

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

The hook runs after each successful store. A hook failure is a warning, not a
failed store, because the secret is already written.

## Install

```bash
go build -o ~/.local/bin/sesame .
ln -sf sesame ~/.local/bin/sm

sesame completion fish > ~/.config/fish/completions/sesame.fish
sm completion fish > ~/.config/fish/completions/sm.fish
```

Bash and zsh completion work with `sesame completion bash|zsh`; see
`sesame completion --help`.

`secret-restore-key` stays a separate script: it is a one-time KeePassXC
bootstrap path, not part of the daily vault flow.
