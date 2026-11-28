#include "pcap_file.hpp"
#include <fstream>
#include <cstring>

namespace groundwire {

struct PcapGlobalHeader {
    uint32_t magicNumber;
    uint16_t versionMajor;
    uint16_t versionMinor;
    int32_t thisZone;
    uint32_t sigFigs;
    uint32_t snapLen;
    uint32_t network;
};

struct PcapRecordHeader {
    uint32_t tsSec;
    uint32_t tsUsec;
    uint32_t inclLen;
    uint32_t origLen;
};

static const uint32_t PCAP_MAGIC = 0xa1b2c3d4;
static const uint32_t LINKTYPE_ETHERNET = 1;

bool readPcapFile(const std::string& path, std::vector<RawPacket>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return false;

    PcapGlobalHeader gh{};
    f.read(reinterpret_cast<char*>(&gh), sizeof(gh));
    if (!f || gh.magicNumber != PCAP_MAGIC) return false;

    while (true) {
        PcapRecordHeader rh{};
        f.read(reinterpret_cast<char*>(&rh), sizeof(rh));
        if (!f) break;

        RawPacket pkt;
        pkt.tsSec = rh.tsSec;
        pkt.tsUsec = rh.tsUsec;
        pkt.data.resize(rh.inclLen);
        f.read(reinterpret_cast<char*>(pkt.data.data()), rh.inclLen);
        if (!f) break;
        out.push_back(std::move(pkt));
    }
    return true;
}

bool writePcapFile(const std::string& path, const std::vector<RawPacket>& packets) {
    std::ofstream f(path, std::ios::binary);
    if (!f.is_open()) return false;

    PcapGlobalHeader gh{};
    gh.magicNumber = PCAP_MAGIC;
    gh.versionMajor = 2;
    gh.versionMinor = 4;
    gh.thisZone = 0;
    gh.sigFigs = 0;
    gh.snapLen = 65535;
    gh.network = LINKTYPE_ETHERNET;
    f.write(reinterpret_cast<const char*>(&gh), sizeof(gh));

    for (auto& pkt : packets) {
        PcapRecordHeader rh{};
        rh.tsSec = pkt.tsSec;
        rh.tsUsec = pkt.tsUsec;
        rh.inclLen = (uint32_t)pkt.data.size();
        rh.origLen = (uint32_t)pkt.data.size();
        f.write(reinterpret_cast<const char*>(&rh), sizeof(rh));
        f.write(reinterpret_cast<const char*>(pkt.data.data()), (std::streamsize)pkt.data.size());
    }
    return true;
}

} // namespace groundwire
