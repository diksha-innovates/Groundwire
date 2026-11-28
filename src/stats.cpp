#include "stats.hpp"
#include <iostream>
#include <algorithm>
#include <vector>

namespace groundwire {

void Stats::record(const ParsedPacket& pkt) {
    totalPackets_++;
    totalBytes_ += pkt.totalLen;

    std::string proto = "OTHER";
    if (pkt.l4 == L4Proto::TCP) proto = "TCP";
    else if (pkt.l4 == L4Proto::UDP) proto = "UDP";
    else if (pkt.l4 == L4Proto::ICMP) proto = "ICMP";
    if (pkt.dns.isDns) proto = "DNS";
    protoCounts_[proto]++;

    if (pkt.hasIp) {
        talkerBytes_[pkt.srcIp] += pkt.totalLen;
        talkerPackets_[pkt.srcIp]++;
    }
}

void Stats::printSummary() const {
    std::cout << "\n================ Groundwire Capture Stats ================\n";
    std::cout << "Total packets: " << totalPackets_ << "\n";
    std::cout << "Total bytes:   " << totalBytes_ << "\n";

    std::cout << "\nProtocol breakdown:\n";
    for (auto& [proto, count] : protoCounts_) {
        double pct = totalPackets_ ? (100.0 * count / totalPackets_) : 0.0;
        std::cout << "  " << proto << ": " << count << " (" << pct << "%)\n";
    }

    std::vector<std::pair<std::string, size_t>> talkers(talkerBytes_.begin(), talkerBytes_.end());
    std::sort(talkers.begin(), talkers.end(),
              [](auto& a, auto& b) { return a.second > b.second; });

    std::cout << "\nTop talkers (by bytes sent):\n";
    int shown = 0;
    for (auto& [ip, bytes] : talkers) {
        if (shown++ >= 5) break;
        std::cout << "  " << ip << ": " << bytes << " bytes, "
                  << talkerPackets_.at(ip) << " packets\n";
    }
    std::cout << "============================================================\n\n";
}

} // namespace groundwire
