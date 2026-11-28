#pragma once
#include "packet.hpp"
#include <cstdint>
#include <cstddef>

namespace groundwire {

// Parses a raw Ethernet frame (as captured off the wire or from a pcap file).
ParsedPacket parseEthernetFrame(const uint8_t* data, size_t len);

} // namespace groundwire
