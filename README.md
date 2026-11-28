# Groundwire

A raw-socket packet sniffer and protocol analyzer in C++17. It parses
Ethernet/IPv4/TCP/UDP/DNS headers from either live traffic (Linux,
CAP_NET_RAW/root), an existing pcap capture file, or a built-in synthetic
packet generator — and produces human-readable per-packet summaries plus
protocol/top-talker statistics.

## Problem it solves

When something's wrong on the network - a service suddenly slow, unexpected
DNS lookups, a port that shouldn't be reachable - the fastest way to find out
what's actually happening on the wire is to look at the packets directly,
not trust a higher-level log that might be lying or missing. Tools like
`tcpdump`/Wireshark solve this generally; Groundwire re-implements the core
of that workflow at a scale you can read in an afternoon: parse real frame
bytes into structured fields, and summarize who's talking to whom, over what
protocol, and how much. The catch with any raw-socket sniffer is that it
needs elevated privileges to open `AF_PACKET`/`AF_INET` raw sockets, so this
tool is explicit about that requirement and also works fully unprivileged
against pcap files or synthetic traffic, so it's actually demoable in CI or
on a laptop without `sudo`.

## Architecture

```
            +-----------------------+
 (1) Live   |  AF_PACKET raw socket | --requires root / CAP_NET_RAW (Linux)
            +-----------+-----------+
                        |
 (2) pcap file          |            (3) synthetic generator
   read 24B global hdr  |              build real Ethernet/IPv4/
   + 16B record headers |              TCP/UDP/DNS byte frames
            |            \            in memory, no NIC needed
            v             v           /
        raw Ethernet frame bytes <---+
                        |
                        v
              parseEthernetFrame()
         Eth -> IPv4 -> TCP/UDP -> DNS
                        |
                        v
           ParsedPacket{src,dst,ports,flags,dns}
                        |
              +---------+---------+
              |                   |
       per-packet summary    Stats::record()
       (printed live)        (protocol counts, top talkers by bytes)
```

Three independent ways to get frame bytes into the same parser, so the
parsing/reporting logic is identical no matter where the bytes came from:

1. **`--live <iface> <count>`**: opens an `AF_PACKET`/`SOCK_RAW` socket bound
   to an interface (Linux only). Requires root or `CAP_NET_RAW`; if it can't
   get a raw socket, it prints exactly why and exits with a distinct code
   instead of hanging or crashing.
2. **`--pcap <file>`**: reads a real classic libpcap-format file (the same
   format `tcpdump -w` produces) — implemented from scratch (24-byte global
   header + 16-byte per-record headers), no `libpcap` dependency.
3. **`--gen <count> [out.pcap]`**: builds syntactically valid Ethernet +
   IPv4 + TCP (SYN/SYN-ACK) + UDP + DNS-query frames byte-by-byte in memory,
   so the whole analysis pipeline is exercisable with zero privileges and
   zero real network traffic — optionally also saved as a real `.pcap` file
   that `file(1)`/Wireshark will recognize.

## Build & run

```bash
cmake -B build -S .
cmake --build build
ctest --test-dir build

./scripts/demo_no_root.sh         # full demo, no privileges needed
sudo ./scripts/demo_live_root.sh eth0 20   # real live capture (Linux + root)
```

## What was hard / interesting

- Building byte-correct synthetic frames by hand: a one-line mistake (using
  `htonl`/integer byte-swapping on an `in_addr` that's already in
  network-byte-order) silently reversed every generated IP address
  (`10.0.0.5` became `5.0.0.10`) until caught by actually printing the
  parsed output and eyeballing it against the generator's input — a good
  reminder that checksums and "looks structurally fine" don't catch byte-order
  bugs.
- Implementing a minimal but spec-correct pcap file reader/writer so that
  real tools (`file`, Wireshark, `tcpdump -r`) treat the output as a genuine
  capture, without pulling in `libpcap`.
- Handling partial/compressed DNS name encoding just enough to decode
  synthetic and typical real queries, while being explicit that full
  RFC 1035 name-compression (pointer-following) isn't implemented.
- Making the privilege boundary a first-class, testable code path: `--live`
  on a non-Linux host or without `CAP_NET_RAW` prints a clear diagnostic and
  returns a distinct exit code, rather than the common failure mode of
  raw-socket tools either silently capturing nothing or segfaulting.

## Resume bullets

- Built a C++17 packet analyzer that parses Ethernet/IPv4/TCP/UDP/DNS headers
  from raw bytes, supporting live AF_PACKET capture, pcap file ingestion, and
  a from-scratch synthetic traffic generator for privilege-free demos.
- Implemented a minimal libpcap-file-format reader/writer from the binary
  spec (no libpcap dependency), producing captures verified readable by
  standard tools (`file`, Wireshark).
- Designed graceful privilege-degradation: raw-socket capture failures due to
  missing CAP_NET_RAW are caught and reported with actionable fallback
  guidance instead of crashing.
- Added protocol-breakdown and top-talker traffic statistics (bytes/packets
  per host) computed in a single streaming pass over parsed packets.
