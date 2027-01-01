#!/usr/bin/env bash
# Records docs/demo/demo.gif against an empty, throwaway PostgreSQL database.
#
#   DATABASE_URL=postgres://postgres:testpassword@localhost:5432/demo docs/demo/record.sh
#
# Needs pgroles, psql, asciinema and agg (https://github.com/asciinema/agg) on
# PATH. It creates two tables and three roles, so never point it at a real
# database.
set -euo pipefail

: "${DATABASE_URL:?set DATABASE_URL to an empty, throwaway database}"
cd "$(dirname "$0")"

# The recording shows plans, not connection logs.
export RUST_LOG=warn

cast=$(mktemp --suffix=.cast)
trap 'rm -f "$cast"' EXIT

psql "$DATABASE_URL" -q -v ON_ERROR_STOP=1 -f setup.sql
pgroles apply

asciinema rec --overwrite --cols 84 --rows 26 -c ./play.sh "$cast"
agg --theme monokai --font-size 18 --idle-time-limit 5 --last-frame-duration 5 "$cast" demo.gif
