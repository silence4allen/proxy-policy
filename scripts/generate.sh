#!/bin/sh
set -eu
# Pass the same explicit build arguments as on Windows. No network unless --refresh.
exec python3 "$(dirname "$0")/../proxy_policy.py" build "$@"
