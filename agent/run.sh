#!/bin/bash
# QED-1: loads .env next to this script, then runs `python3 -m qed1 <command>`.
cd "$(dirname "$0")"
if [ ! -f .env ]; then echo "no .env — copy .env.example to .env and fill it in"; exit 1; fi
set -a; . ./.env; set +a
exec python3 -m qed1 "${@:-run}"
