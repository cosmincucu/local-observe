#!/usr/bin/env bash
# console-terminal-attach — what ttyd runs for one browser: attach to the tmux session the URL
# names. The name is the one argument a browser can choose (ttyd --url-arg), so it is checked
# here against the same pattern the broker creates with, and nothing else of it reaches tmux.
# A name that does not exist is not created here: terminals are created through the broker, so
# a mistyped link shows a sentence instead of starting a shell nobody listed.
set -u
name="${1:-}"
if ! [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]]; then
  echo "This link does not name a terminal."
  sleep 5
  exit 1
fi
prefix="${LO_CONSOLE_TERMINAL_PREFIX:-console-}"
if ! tmux has-session -t "=${prefix}$name" 2>/dev/null; then
  echo "The terminal '$name' is not running. Start it from the Terminals tab."
  sleep 5
  exit 1
fi
exec tmux attach-session -t "=${prefix}$name"
