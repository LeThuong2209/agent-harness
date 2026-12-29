#!/bin/sh
# Runs inside the container: sign in the first time, then open the harness.
cli=${HARNESS_CLI_DIR:-/opt/cli}

has_claude() { PATH="$cli/claude/bin:$PATH" claude auth status >/dev/null 2>&1; }
has_codex() { PATH="$cli/codex/bin:$PATH" codex login status >/dev/null 2>&1; }

yes_to() {
    printf '%s [y/N] ' "$1"
    read -r answer || return 1
    case $answer in y|Y|yes) return 0 ;; *) return 1 ;; esac
}

sign_in() {
    echo "The harness uses your own Claude or ChatGPT account. One of them is enough; with both, Codex leads and Claude writes."
    has_claude || { yes_to "Sign in to Claude Code?" && PATH="$cli/claude/bin:$PATH" claude auth login; }
    has_codex || { yes_to "Sign in to Codex?" && PATH="$cli/codex/bin:$PATH" codex login --device-auth; }
}

if [ "$1" = login ]; then
    sign_in
    if has_claude || has_codex; then exit 0; fi
    echo "error: still not signed in to Claude Code or Codex" >&2
    exit 2
fi
case $1 in
    -h|--help|verify|rollback|sandbox-*) exec harness "$@" ;; # no model is called
esac
if ! has_claude && ! has_codex; then
    sign_in
fi
found=
if has_claude; then found="$cli/claude/bin"; fi
if has_codex; then found="$found${found:+:}$cli/codex/bin"; fi
if [ -z "$found" ]; then
    echo "error: not signed in to Claude Code or Codex; run: harness login" >&2
    exit 2
fi
export PATH="$found:$PATH"
exec harness "$@"
