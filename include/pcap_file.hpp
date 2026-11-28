#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <functional>

namespace groundwire {

// Minimal classic libpcap file format reader/writer (magic 0xa1b2c3d4,
// Ethernet link type). Good enough to read/write captures produced by this
// tool or inspected with `file`/`tcpdump -r` for sanity-checking.

struct RawPacket {
    std::vector<uint8_t> data;
    uint32_t tsSec = 0;
    uint32_t tsUsec = 0;
};

// Reads all packets from a pcap file. Returns false if the file couldn't be
// opened or the magic number doesn't match.
bool readPcapFile(const std::string& path, std::vector<RawPacket>& out);

// Writes a list of raw Ethernet frames to a pcap file.
bool writePcapFile(const std::string& path, const std::vector<RawPacket>& packets);

} // namespace groundwire
