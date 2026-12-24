#!/bin/sh
# XNF CRAFTS launcher - works on any Pterodactyl Python image.
# Raise the open-file limit so 1000+ bots never hit the socket limit.
ulimit -n 65535 2>/dev/null || ulimit -n 65536 2>/dev/null || true

cd "$(dirname "$0")" || exit 1
PY=""
for candidate in python3 python python3.13 python3.12 python3.11 python3.10; do
    if command -v "$candidate" >/dev/null 2>&1; then PY="$candidate"; break; fi
done
if [ -z "$PY" ]; then
    echo "Python nahi mila - panel egg me Python image set karo."
    exit 1
fi
echo "Starting XNF CRAFTS with $PY (open files: $(ulimit -n)) ..."
exec "$PY" main.py
