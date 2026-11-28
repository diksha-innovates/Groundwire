#include "generator.hpp"
#include <cstring>
#include <ctime>
#include <arpa/inet.h>
#include <vector>
#include <string>

namespace groundwire {

static void putMac(std::vector<uint8_t>& buf, const uint8_t mac[6]) {
    buf.insert(buf.end(), mac, mac + 6);
}

static void putU16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back((v >> 8) & 0xFF);
    buf.push_back(v & 0xFF);
}

static void putU32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back((v >> 24) & 0xFF);
    buf.push_back((v >> 16) & 0xFF);
    buf.push_back((v >> 8) & 0xFF);
    buf.push_back(v & 0xFF);
}

// Appends the 4 wire-order bytes of an IPv4 address directly (avoids
// reinterpreting the already-network-order in_addr as a host-order uint32_t,
// which would reverse the byte order on little-endian hosts).
static void putIp(std::vector<uint8_t>& buf, const char* s) {
    struct in_addr a{};
    inet_pton(AF_INET, s, &a);
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&a.s_addr);
    buf.insert(buf.end(), bytes, bytes + 4);
}

// Builds a full Ethernet+IPv4+TCP frame (no payload).
static std::vector<uint8_t> buildTcpFrame(const char* srcIp, const char* dstIp,
                                           uint16_t srcPort, uint16_t dstPort,
                                           uint8_t flags, uint8_t ethLast) {
    std::vector<uint8_t> f;
    uint8_t dstMac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t srcMac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, ethLast};
    putMac(f, dstMac);
    putMac(f, srcMac);
    putU16(f, 0x0800); // IPv4

    // IPv4 header (20 bytes, no options)
    size_t ipStart = f.size();
    f.push_back(0x45); // version 4, IHL 5
    f.push_back(0x00); // DSCP/ECN
    putU16(f, 40);     // total length = 20 (ip) + 20 (tcp)
    putU16(f, 0x1234);
    putU16(f, 0x4000); // flags/frag
    f.push_back(64);   // TTL
    f.push_back(6);    // proto TCP
    putU16(f, 0);      // checksum (unset, not validated by our parser)
    putIp(f, srcIp);
    putIp(f, dstIp);
    (void)ipStart;

    // TCP header (20 bytes, no options)
    putU16(f, srcPort);
    putU16(f, dstPort);
    putU32(f, 1000);  // seq
    putU32(f, 0);     // ack
    f.push_back(0x50); // data offset 5
    f.push_back(flags);
    putU16(f, 65535); // window
    putU16(f, 0);     // checksum
    putU16(f, 0);     // urgent ptr

    return f;
}

static std::vector<uint8_t> buildUdpFrame(const char* srcIp, const char* dstIp,
                                           uint16_t srcPort, uint16_t dstPort,
                                           const std::vector<uint8_t>& payload,
                                           uint8_t ethLast) {
    std::vector<uint8_t> f;
    uint8_t dstMac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t srcMac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, ethLast};
    putMac(f, dstMac);
    putMac(f, srcMac);
    putU16(f, 0x0800);

    uint16_t udpLen = (uint16_t)(8 + payload.size());
    uint16_t ipTotalLen = (uint16_t)(20 + udpLen);

    f.push_back(0x45);
    f.push_back(0x00);
    putU16(f, ipTotalLen);
    putU16(f, 0x5678);
    putU16(f, 0x4000);
    f.push_back(64);
    f.push_back(17); // UDP
    putU16(f, 0);
    putIp(f, srcIp);
    putIp(f, dstIp);

    putU16(f, srcPort);
    putU16(f, dstPort);
    putU16(f, udpLen);
    putU16(f, 0); // checksum
    f.insert(f.end(), payload.begin(), payload.end());

    return f;
}

static std::vector<uint8_t> buildDnsQuery(uint16_t id, const std::string& name) {
    std::vector<uint8_t> d;
    putU16(d, id);
    putU16(d, 0x0100); // standard query, recursion desired
    putU16(d, 1);      // qdcount
    putU16(d, 0);
    putU16(d, 0);
    putU16(d, 0);

    size_t start = 0;
    while (start < name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        uint8_t len = (uint8_t)(dot - start);
        d.push_back(len);
        d.insert(d.end(), name.begin() + start, name.begin() + dot);
        start = dot + 1;
    }
    d.push_back(0);
    putU16(d, 1); // A record
    putU16(d, 1); // IN
    return d;
}

std::vector<RawPacket> generateSyntheticTraffic(int count) {
    std::vector<RawPacket> packets;
    const char* hosts[] = {"10.0.0.5", "10.0.0.6", "10.0.0.7"};
    const char* server = "93.184.216.34"; // example.com-ish
    const char* dnsServer = "8.8.8.8";
    const char* domains[] = {"example.com", "api.internal.service", "cdn.assets.io"};

    uint32_t t = (uint32_t)time(nullptr);

    for (int i = 0; i < count; i++) {
        RawPacket pkt;
        pkt.tsSec = t + i;
        pkt.tsUsec = (uint32_t)(i * 1000);

        int kind = i % 4;
        const char* host = hosts[i % 3];
        uint8_t ethLast = (uint8_t)(2 + (i % 3));

        if (kind == 0) {
            pkt.data = buildTcpFrame(host, server, 40000 + i, 443, 0x02, ethLast); // SYN
        } else if (kind == 1) {
            pkt.data = buildTcpFrame(server, host, 443, 40000 + i, 0x12, ethLast); // SYN+ACK
        } else if (kind == 2) {
            auto dnsPayload = buildDnsQuery((uint16_t)(1000 + i), domains[i % 3]);
            pkt.data = buildUdpFrame(host, dnsServer, 50000 + i, 53, dnsPayload, ethLast);
        } else {
            std::vector<uint8_t> payload = {'p', 'i', 'n', 'g'};
            pkt.data = buildUdpFrame(host, server, 51000 + i, 9999, payload, ethLast);
        }
        packets.push_back(std::move(pkt));
    }
    return packets;
}

} // namespace groundwire
