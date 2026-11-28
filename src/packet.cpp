#include "packet.hpp"
#include <sstream>

namespace groundwire {

static std::string protoName(L4Proto p) {
    switch (p) {
        case L4Proto::TCP: return "TCP";
        case L4Proto::UDP: return "UDP";
        case L4Proto::ICMP: return "ICMP";
        default: return "?";
    }
}

std::string ParsedPacket::summary() const {
    std::ostringstream oss;
    if (!valid) return "<invalid packet>";

    if (!hasIp) {
        oss << srcMac << " -> " << dstMac << "  ethertype=0x" << std::hex << etherType
            << std::dec << "  len=" << totalLen << " (non-IPv4)";
        return oss.str();
    }

    oss << srcIp;
    if (l4 == L4Proto::TCP || l4 == L4Proto::UDP) oss << ":" << srcPort;
    oss << " -> " << dstIp;
    if (l4 == L4Proto::TCP || l4 == L4Proto::UDP) oss << ":" << dstPort;
    oss << "  [" << protoName(l4) << "]";
    if (l4 == L4Proto::TCP) {
        oss << " flags=";
        if (tcpFlags & 0x02) oss << "S";
        if (tcpFlags & 0x10) oss << "A";
        if (tcpFlags & 0x01) oss << "F";
        if (tcpFlags & 0x04) oss << "R";
        if (tcpFlags & 0x08) oss << "P";
    }
    if (dns.isDns) {
        oss << "  DNS " << (dns.isQuery ? "query" : "response") << " id=" << dns.id;
        for (auto& n : dns.names) oss << " " << n;
    }
    oss << "  len=" << totalLen;
    return oss.str();
}

} // namespace groundwire
