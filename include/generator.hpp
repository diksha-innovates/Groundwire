#pragma once
#include "pcap_file.hpp"
#include <vector>

namespace groundwire {

// Generates a synthetic but structurally valid set of Ethernet frames
// (ARP-free, IPv4 only): a mix of TCP handshakes, UDP traffic and DNS
// queries/responses, so the tool is demoable without root/live capture.
std::vector<RawPacket> generateSyntheticTraffic(int count);

} // namespace groundwire
