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
```

`get`, `store`, `env` and the first argument of `push-gh` complete from the
vault, filtered by prefix.

## Vault

Defaults match the existing Chezmoi setup:

- vault: `~/.secrets/<name>.age`
- identity: `~/.config/chezmoi/key.txt`
- recipient: the public age recipient in `vault.go`

Override with `SECRETS_DIR`, `AGE_IDENTITY` and `AGE_RECIPIENT`. `store` uses
the `age` Go library directly, so plaintext never touches disk and no external
`age` binary is needed.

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
