#!/usr/bin/env bash
# Demonstrates Groundwire fully without root: generates synthetic traffic,
# saves it as a real pcap file, re-reads that pcap file, and shows that
# --live gracefully reports why it can't run unprivileged instead of
# crashing or silently doing nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -x build/groundwire ]; then
  echo "=== Building Groundwire ==="
  cmake -B build -S .
  cmake --build build
fi

echo "=== Running unit tests ==="
./build/groundwire_tests

echo
echo "=== Generating 25 synthetic packets and saving to /tmp/groundwire_demo.pcap ==="
./build/groundwire --gen 25 /tmp/groundwire_demo.pcap

echo
echo "=== Re-reading that pcap file from disk (proves it's a real, valid pcap) ==="
file /tmp/groundwire_demo.pcap || true
./build/groundwire --pcap /tmp/groundwire_demo.pcap

echo
echo "=== Attempting --live capture (expected to fail gracefully without root/Linux) ==="
set +e
./build/groundwire --live eth0 5
RC=$?
set -e
echo "(exit code $RC - this is the expected graceful fallback message, not a crash)"

echo
echo "=== Demo complete ==="
