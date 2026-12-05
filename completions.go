package main

import (
	"fmt"
	"io"
)

func printCompletion(shell string, stdout, stderr io.Writer) int {
	switch shell {
	case "zsh":
		fmt.Fprint(stdout, zshCompletion)
		return 0
	case "bash":
		fmt.Fprint(stdout, bashCompletion)
		return 0
	default:
		fmt.Fprintf(stderr, "swhere: unsupported shell %q (supported: zsh, bash)\n", shell)
		return 2
	}
}

const zshCompletion = `#compdef swhere

_swhere() {
  local context state state_descr line
  typeset -A opt_args

  _arguments -C \
    '(- *)-version[Print version and exit]' \
    '(- *)-h[Show help]' \
    '(- *)-help[Show help]' \
    '(- *)-completion[Print shell completion script]:shell:(zsh bash)' \
    '-json[Output structured JSON]' \
    '-all[Run all probes regardless of target type]' \
    '-v[Show verbose output including probe timing]' \
    '*: :->args'

  case "$state" in
    args)
      [[ "$PREFIX" == -* ]] && return 0
      _command_names -e
      ;;
  esac
}

_swhere "$@"
`

const bashCompletion = `_swhere() {
  local cur prev opts
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  opts="-json -all -v -completion -version -help"

  case "$prev" in
    -completion)
      COMPREPLY=( $(compgen -W "zsh bash" -- "$cur") )
      return 0
      ;;
  esac

  if [[ "$cur" == -* ]]; then
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
    return 0
  fi

  COMPREPLY=( $(compgen -c -- "$cur") )
}

complete -F _swhere swhere
`
