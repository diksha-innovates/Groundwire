#include "packet.hpp"
#include "parser.hpp"
#include "stats.hpp"
#include "pcap_file.hpp"
#include "generator.hpp"
#include "capture.hpp"
#include <iostream>
#include <cstring>

using namespace groundwire;

static void printUsage(const char* prog) {
    std::cerr << "Usage:\n"
              << "  " << prog << " --pcap <file>            parse an existing pcap capture\n"
              << "  " << prog << " --gen <count> [out.pcap]  generate synthetic traffic and analyze it\n"
              << "                                           (optionally also save it as a pcap file)\n"
              << "  " << prog << " --live <iface> <count>    live capture (Linux + root/CAP_NET_RAW only)\n";
}

static void processFrames(const std::vector<RawPacket>& packets) {
    Stats stats;
    int i = 0;
    for (auto& raw : packets) {
        ParsedPacket pkt = parseEthernetFrame(raw.data.data(), raw.data.size());
        std::cout << "[" << i++ << "] " << pkt.summary() << "\n";
        if (pkt.valid) stats.record(pkt);
    }
    stats.printSummary();
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    std::string mode = argv[1];

    if (mode == "--pcap" && argc >= 3) {
        std::vector<RawPacket> packets;
        if (!readPcapFile(argv[2], packets)) {
            std::cerr << "groundwire: failed to read pcap file '" << argv[2] << "'\n";
            return 1;
        }
        std::cout << "groundwire: loaded " << packets.size() << " packets from " << argv[2] << "\n\n";
        processFrames(packets);
        return 0;
    }

    if (mode == "--gen" && argc >= 3) {
        int count = std::atoi(argv[2]);
        auto packets = generateSyntheticTraffic(count);
        std::cout << "groundwire: generated " << packets.size() << " synthetic packets\n\n";
        if (argc >= 4) {
            if (writePcapFile(argv[3], packets)) {
                std::cout << "groundwire: wrote synthetic capture to " << argv[3] << "\n\n";
            } else {
                std::cerr << "groundwire: failed to write pcap file '" << argv[3] << "'\n";
            }
        }
        processFrames(packets);
        return 0;
    }

    if (mode == "--live" && argc >= 4) {
        std::string iface = argv[2];
        int count = std::atoi(argv[3]);
        Stats stats;
        int i = 0;
        bool ok = liveCapture(iface, count, [&](const uint8_t* data, size_t len) {
            ParsedPacket pkt = parseEthernetFrame(data, len);
            std::cout << "[" << i++ << "] " << pkt.summary() << "\n";
            if (pkt.valid) stats.record(pkt);
        });
        if (!ok) {
            std::cerr << "\ngroundwire: live capture unavailable in this environment. "
                       << "Try:\n  " << argv[0] << " --gen 20\n  " << argv[0] << " --pcap <file>\n";
            return 2;
        }
        stats.printSummary();
        return 0;
    }

    printUsage(argv[0]);
    return 1;
}
