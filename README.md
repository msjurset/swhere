# swhere

`swhere` is a fast, 100% local, zero-dependency Go CLI that locates the origin of commands, shadowed binaries, aliases, shell functions, environment variables, bound ports, LaunchAgents/LaunchDaemons, and configuration files in milliseconds.

## Features

- **Port Probe** (`:8080`, `8080`, `tcp:8080`, `udp:53`): Inspects listening and bound sockets via `lsof` and `ps`, reporting process name, PID, user, protocol/address, executable path, and cross-referenced Homebrew formulae or LaunchAgent/LaunchDaemon plists.
- **Full `$PATH` & Shadow Detection**: Scans every directory in `$PATH` in precedence order (not just the first match), resolves symlinks, flags shadowed duplicates, and identifies Homebrew Cellar and Caskroom origins.
- **Shell Definition & Origin Lookup**: Consumes `SWHERE_SHELL_DEF` (from the Zsh wrapper) and scans `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.aliases`, `~/.zsh.d/*`, and `~/.zfuncs/<target>` for exact `file:line` alias and function definitions.
- **Environment Variable Probe with Secret Redaction**: Checks whether a variable is set in the active environment and locates `file:line` assignments across shell startup files and `.env`/`.env.local` in the working directory. Automatically redacts values and assignment snippets for sensitive names (`KEY`, `SECRET`, `TOKEN`, `PASS`, `AUTH`, `CRED`, `PRIVATE`, `COOKIE`, `SESSION`, `JWT`, `BEARER`, `API`, `CERT`, `SALT`, `SIGN`).
- **Service & Config Discovery**: Scans `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, `/opt/homebrew/etc`, `~/.config/<target>`, and `~/.<target>*` dotfiles in `$HOME`.
- **macOS App Provenance**: Inspects `/Applications/<App>.app` (e.g. `swhere Spotless`, `origin Ghostty`) to determine whether an app came from Homebrew Cask, the Mac App Store, a `.pkg` installer (`pkgutil` + `InstallHistory.plist`), or a direct developer download (`mdls kMDItemWhereFroms` + `codesign`).
- **Clean Output**: Tagged terminal output (`[app]`, `[install]`, `[signed]`, `[pkg]`, `[receipt]`, `[from]`, `[path]`, `[alias]`, `[func]`, `[env]`, `[port]`, `[service]`, `[config]`, `[brew]`) respecting `NO_COLOR` and non-TTY stdout, plus `-json` for machine-readable output.

## Installation

```sh
make all && make install
```

This installs:
- Binary: `~/.local/bin/swhere` (and `~/workspace/go/bin/swhere` if present)
- Man page: `~/.local/share/man/man1/swhere.1`
- Zsh completion: `~/.oh-my-zsh/custom/completions/_swhere`

## Usage

```sh
swhere [flags] <target> [target...]
```

### Flags

| Flag | Description |
| :--- | :--- |
| `-json` | Output structured JSON |
| `-all` | Run all probes regardless of target type |
| `-v` | Show verbose output including probe timing and full env values |
| `-completion <shell>` | Print shell completion script (`zsh` or `bash`) |
| `-version` | Print version and exit |

### Examples

```sh
# Locate a command, all shadowed copies in $PATH, Brew origin, and configs
swhere ls

# Inspect an environment variable and where it is exported
swhere PATH

# Inspect a sensitive variable (value and snippets are automatically redacted)
swhere GITHUB_TOKEN

# Find what is listening on port 8080 and its backing binary/service
swhere :8080
swhere tcp:5432

# Run every probe and emit structured JSON
swhere -all -json how
```

## Zsh Integration

Sourcing `~/.zsh.d/swhere.zsh` wraps `swhere` to pass live `whence -v` output via `SWHERE_SHELL_DEF` so interactive aliases and functions are resolved alongside their exact `file:line` definitions, and registers `_swhere` tab completion.

## License

MIT — see [LICENSE](LICENSE).
