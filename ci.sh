#!/bin/sh
# Offline CI only; simulation uses explicitly synthetic keys and records.
set -eu
cd "$(dirname "$0")"
python3 -m compileall -q cpp tests
python3 -m unittest discover -s tests -v
python3 -m cpp live-evaluate
python3 -m cpp registry-check
python3 -m cpp provider-inventory
python3 -m cpp simulate
python3 -m cpp verify-audit
