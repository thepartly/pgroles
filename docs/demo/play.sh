#!/usr/bin/env bash
# Types and runs the commands shown in the README recording. Every line of
# output comes from the real command; only the typing is simulated.
set -u

say() {
  printf '\033[2m# %s\033[0m\n' "$1"
  sleep 1.2
}

run() {
  printf '\033[1;32m$\033[0m '
  local i
  for ((i = 0; i < ${#1}; i++)); do
    printf '%s' "${1:i:1}"
    sleep 0.03
  done
  sleep 0.4
  printf '\n'
  eval "$1"
  printf '\n'
  sleep "$2"
}

say 'pgroles.yaml says who can read what. Does the database agree?'
run 'pgroles diff' 2

say 'Later, someone grants access by hand.'
run 'psql $DATABASE_URL -c "GRANT SELECT ON customers TO intern"' 1.5

say 'The next diff finds it, and shows the SQL that undoes it.'
run 'pgroles diff' 4

run 'pgroles apply' 2
run 'pgroles diff' 3
