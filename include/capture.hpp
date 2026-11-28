#pragma once
#include <functional>
#include <cstdint>
#include <cstddef>
#include <string>

namespace groundwire {

// Captures `maxPackets` live frames from `ifaceName` using an AF_PACKET raw
// socket (Linux only, requires CAP_NET_RAW / root). For each captured frame,
// calls `onFrame(data, len)`. Returns false immediately with an error message
// on stderr if raw sockets aren't available/permitted on this platform, so
// callers can fall back to pcap/generator mode.
bool liveCapture(const std::string& ifaceName, int maxPackets,
                  const std::function<void(const uint8_t*, size_t)>& onFrame);

} // namespace groundwire
