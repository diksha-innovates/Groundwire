#include "parser.hpp"
#include <cstring>
#include <sstream>
#include <iomanip>
#include <arpa/inet.h>

namespace groundwire {

static std::string macToStr(const uint8_t* m) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 6; i++) {
        if (i) oss << ":";
        oss << std::setw(2) << (int)m[i];
    }
    return oss.str();
}

static std::string ipToStr(uint32_t ipNetOrder) {
    char buf[INET_ADDRSTRLEN];
    struct in_addr a;
    a.s_addr = ipNetOrder;
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return std::string(buf);
}

// Minimal DNS name decompression (no pointer-following needed for our
// synthetic/sample captures, but we handle the common inline-label case).
static std::vector<std::string> parseDnsNames(const uint8_t* data, size_t len, int qdcount) {
    std::vector<std::string> names;
    size_t off = 12; // after header
    for (int q = 0; q < qdcount && off < len; q++) {
        std::string name;
        while (off < len && data[off] != 0) {
            uint8_t labelLen = data[off];
            if (labelLen & 0xC0) break; // compressed pointer, skip (rare in synthetic data)
            off++;
            if (off + labelLen > len) break;
            if (!name.empty()) name += ".";
            name.append((const char*)data + off, labelLen);
            off += labelLen;
        }
        off++; // null terminator
        off += 4; // qtype + qclass
        if (!name.empty()) names.push_back(name);
    }
    return names;
}

ParsedPacket parseEthernetFrame(const uint8_t* data, size_t len) {
    ParsedPacket pkt;
    pkt.totalLen = len;
    if (len < 14) return pkt; // too short for an Ethernet header

    pkt.dstMac = macToStr(data);
    pkt.srcMac = macToStr(data + 6);
    pkt.etherType = (uint16_t(data[12]) << 8) | data[13];
    pkt.valid = true;

    if (pkt.etherType != 0x0800) return pkt; // only IPv4 parsed in detail

    const uint8_t* ip = data + 14;
    if (len < 14 + 20) return pkt;

    uint8_t verIhl = ip[0];
    uint8_t ihl = (verIhl & 0x0F) * 4;
    if (ihl < 20 || len < 14u + ihl) return pkt;

    pkt.hasIp = true;
    pkt.ipTotalLen = (uint16_t(ip[2]) << 8) | ip[3];
    pkt.ipProto = ip[9];
    uint32_t srcIpNet, dstIpNet;
    memcpy(&srcIpNet, ip + 12, 4);
    memcpy(&dstIpNet, ip + 16, 4);
    pkt.srcIp = ipToStr(srcIpNet);
    pkt.dstIp = ipToStr(dstIpNet);

    const uint8_t* l4 = ip + ihl;
    size_t l4Len = len - 14 - ihl;

    if (pkt.ipProto == 6 && l4Len >= 20) { // TCP
        pkt.l4 = L4Proto::TCP;
        pkt.srcPort = (uint16_t(l4[0]) << 8) | l4[1];
        pkt.dstPort = (uint16_t(l4[2]) << 8) | l4[3];
        pkt.tcpFlags = l4[13];
    } else if (pkt.ipProto == 17 && l4Len >= 8) { // UDP
        pkt.l4 = L4Proto::UDP;
        pkt.srcPort = (uint16_t(l4[0]) << 8) | l4[1];
        pkt.dstPort = (uint16_t(l4[2]) << 8) | l4[3];

        if ((pkt.srcPort == 53 || pkt.dstPort == 53) && l4Len > 8 + 12) {
            const uint8_t* dnsData = l4 + 8;
            size_t dnsLen = l4Len - 8;
            uint16_t id = (uint16_t(dnsData[0]) << 8) | dnsData[1];
            uint16_t flags = (uint16_t(dnsData[2]) << 8) | dnsData[3];
            int qdcount = (int)((uint16_t(dnsData[4]) << 8) | dnsData[5]);
            pkt.dns.isDns = true;
            pkt.dns.id = id;
            pkt.dns.isQuery = ((flags & 0x8000) == 0);
            pkt.dns.names = parseDnsNames(dnsData, dnsLen, qdcount);
        }
    } else if (pkt.ipProto == 1) {
        pkt.l4 = L4Proto::ICMP;
    }

    return pkt;
}

} // namespace groundwire
