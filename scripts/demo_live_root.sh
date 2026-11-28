#!/usr/bin/env bash
# Run this with sudo on Linux to demonstrate real live packet capture via
# AF_PACKET raw sockets. Requires CAP_NET_RAW (root is simplest).
#
#   sudo ./scripts/demo_live_root.sh [iface] [count]
set -euo pipefail
cd "$(dirname "$0")/.."

IFACE="${1:-eth0}"
COUNT="${2:-20}"

if [ ! -x build/groundwire ]; then
  echo "=== Building Groundwire ==="
  cmake -B build -S .
  cmake --build build
fi

if [ "$(uname -s)" != "Linux" ]; then
  echo "This script requires Linux (AF_PACKET raw sockets). Use scripts/demo_no_root.sh instead."
  exit 1
fi

if [ "$EUID" -ne 0 ]; then
  echo "This script needs root/CAP_NET_RAW to open a raw socket. Re-run with sudo."
  exit 1
fi

echo "=== Live-capturing $COUNT packets on $IFACE ==="
./build/groundwire --live "$IFACE" "$COUNT"
