_swhere() {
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
