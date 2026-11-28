#include "parser.hpp"
#include "generator.hpp"
#include <cassert>
#include <iostream>

using namespace groundwire;

int main() {
    auto packets = generateSyntheticTraffic(8);
    assert(packets.size() == 8);

    int tcpCount = 0, dnsCount = 0;
    for (auto& raw : packets) {
        ParsedPacket pkt = parseEthernetFrame(raw.data.data(), raw.data.size());
        assert(pkt.valid);
        assert(pkt.hasIp);
        if (pkt.l4 == L4Proto::TCP) tcpCount++;
        if (pkt.dns.isDns) {
            dnsCount++;
            assert(!pkt.dns.names.empty());
        }
    }
    assert(tcpCount > 0);
    assert(dnsCount > 0);

    // Sanity-check a hand-built minimal IPv4/UDP frame too.
    uint8_t frame[42] = {};
    // dst mac
    frame[0]=1;frame[1]=2;frame[2]=3;frame[3]=4;frame[4]=5;frame[5]=6;
    // src mac
    frame[6]=6;frame[7]=5;frame[8]=4;frame[9]=3;frame[10]=2;frame[11]=1;
    frame[12]=0x08; frame[13]=0x00; // IPv4
    frame[14]=0x45; // ver/ihl
    frame[16]=0; frame[17]=28; // total len = 20+8
    frame[23]=17; // proto UDP
    frame[26]=10;frame[27]=0;frame[28]=0;frame[29]=1; // src ip
    frame[30]=10;frame[31]=0;frame[32]=0;frame[33]=2; // dst ip
    frame[34]=0x1F;frame[35]=0x90; // src port 8080
    frame[36]=0x00;frame[37]=0x35; // dst port 53
    frame[38]=0;frame[39]=8; // udp len

    ParsedPacket pkt2 = parseEthernetFrame(frame, sizeof(frame));
    assert(pkt2.valid);
    assert(pkt2.hasIp);
    assert(pkt2.l4 == L4Proto::UDP);
    assert(pkt2.srcIp == "10.0.0.1");
    assert(pkt2.dstIp == "10.0.0.2");
    assert(pkt2.dstPort == 53);

    std::cout << "test_parser: all assertions passed (" << tcpCount
              << " tcp, " << dnsCount << " dns packets checked)\n";
    return 0;
}
