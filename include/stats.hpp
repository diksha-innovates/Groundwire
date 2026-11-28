#pragma once
#include "packet.hpp"
#include <map>
#include <string>

namespace groundwire {

class Stats {
public:
    void record(const ParsedPacket& pkt);
    void printSummary() const;

private:
    size_t totalPackets_ = 0;
    size_t totalBytes_ = 0;
    std::map<std::string, size_t> protoCounts_;     // "TCP", "UDP", "ICMP", "OTHER"
    std::map<std::string, size_t> talkerBytes_;      // ip -> bytes
    std::map<std::string, size_t> talkerPackets_;    // ip -> packets
};

} // namespace groundwire
