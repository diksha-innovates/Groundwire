#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace groundwire {

enum class L4Proto { Unknown, TCP, UDP, ICMP };

struct DnsInfo {
    bool isDns = false;
    bool isQuery = true;
    uint16_t id = 0;
    std::vector<std::string> names; // queried/answered names
};

struct ParsedPacket {
    bool valid = false;
    size_t totalLen = 0;

    // Ethernet
    std::string srcMac, dstMac;
    uint16_t etherType = 0;

    // IPv4
    bool hasIp = false;
    std::string srcIp, dstIp;
    uint8_t ipProto = 0;
    uint16_t ipTotalLen = 0;

    // L4
    L4Proto l4 = L4Proto::Unknown;
    uint16_t srcPort = 0, dstPort = 0;
    uint8_t tcpFlags = 0;

    DnsInfo dns;

    std::string summary() const;
};

} // namespace groundwire
