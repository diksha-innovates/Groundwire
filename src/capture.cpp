#include "capture.hpp"
#include <iostream>
#include <cstring>

#if defined(__linux__)
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#endif

namespace groundwire {

bool liveCapture(const std::string& ifaceName, int maxPackets,
                  const std::function<void(const uint8_t*, size_t)>& onFrame) {
#if defined(__linux__)
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        std::cerr << "groundwire: failed to create AF_PACKET raw socket ("
                  << strerror(errno) << "). "
                  << "This mode requires root or CAP_NET_RAW. "
                  << "Use --pcap <file> or --gen <count> instead.\n";
        return false;
    }

    struct ifreq ifr{};
    strncpy(ifr.ifr_name, ifaceName.c_str(), IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        std::cerr << "groundwire: unknown interface '" << ifaceName << "'\n";
        close(sock);
        return false;
    }

    struct sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (bind(sock, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
        std::cerr << "groundwire: failed to bind to interface '" << ifaceName << "'\n";
        close(sock);
        return false;
    }

    uint8_t buf[65536];
    for (int i = 0; i < maxPackets; i++) {
        ssize_t n = recv(sock, buf, sizeof(buf), 0);
        if (n <= 0) break;
        onFrame(buf, (size_t)n);
    }
    close(sock);
    return true;
#else
    (void)maxPackets;
    (void)onFrame;
    std::cerr << "groundwire: live capture (AF_PACKET) requires Linux and "
              << "CAP_NET_RAW/root; this platform/environment doesn't support it. "
              << "Falling back is handled by the caller via --pcap/--gen.\n";
    (void)ifaceName;
    return false;
#endif
}

} // namespace groundwire
