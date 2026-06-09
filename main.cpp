#include <iostream>
#include <fstream>
#include <pcap.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include "ethhdr.h"
#include "iphdr.h"
#include "tcphdr.h"
#include "mac.h"

Mac my_mac;

struct Key {
    uint32_t sip;
    uint16_t sport;
    uint32_t dip;
    uint16_t dport;

    bool operator<(const Key& r) const {
        if (sip != r.sip) return sip < r.sip;
        if (sport != r.sport) return sport < r.sport;
        if (dip != r.dip) return dip < r.dip;
        return dport < r.dport;
    }
};

void usage() {
    printf("syntax : tls-block <interface> <server_name>\n");
    printf("sample : tls-block wlan0 naver.com\n");
}

void get_my_mac(const std::string& dev, Mac* mac) {
    std::ifstream mac_file("/sys/class/net/" + dev + "/address");
    std::string str((std::istreambuf_iterator<char>(mac_file)), std::istreambuf_iterator<char>());
    if (!str.empty()) {
        *mac = Mac(str.c_str());
    }
}

uint16_t checksum(uint16_t* ptr, int len) {
    uint32_t sum = 0;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(uint8_t*)ptr;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~sum;
}

std::string extract_sni(const uint8_t* data, int len) {
    int offset = 0;

    if (offset + 5 > len) return "";
    offset += 5;

    if (offset + 4 > len) return "";
    offset += 4;

    if (offset + 34 > len) return "";
    offset += 34;

    if (offset + 1 > len) return "";
    int session_len = data[offset];
    offset += 1 + session_len;

    if (offset + 2 > len) return "";
    int cipher_len = (data[offset] << 8) | data[offset + 1];
    offset += 2 + cipher_len;

    if (offset + 1 > len) return "";
    int comp_len = data[offset];
    offset += 1 + comp_len;

    if (offset + 2 > len) return "";
    int ext_len = (data[offset] << 8) | data[offset + 1];
    offset += 2;

    int ext_end = offset + ext_len;
    if (ext_end > len) return "";

    while (offset + 4 <= ext_end) {
        uint16_t ext_type = (data[offset] << 8) | data[offset + 1];
        uint16_t ext_size = (data[offset + 2] << 8) | data[offset + 3];
        offset += 4;

        if (ext_type == 0x00) {  // SNI extension
            if (offset + 5 > ext_end) return "";
            offset += 2;
            uint8_t name_type = data[offset++];
            (void)name_type;
            int name_len = (data[offset] << 8) | data[offset + 1];
            offset += 2;
            if (offset + name_len > ext_end) return "";
            return std::string((const char*)(data + offset), name_len);
        }
        offset += ext_size;
    }
    return "";
}

void send_forward_packet(pcap_t* pcap, const EthHdr* ethhdr, const IpHdr* iphdr, const TcpHdr* tcphdr, int data_len) {
    int iphdr_len = iphdr->header_len();
    int tcphdr_len = tcphdr->header_len();
    int total_len = sizeof(EthHdr) + iphdr_len + tcphdr_len;

    uint8_t buf[1500] = {};

    EthHdr* new_eth = (EthHdr*)buf;
    *new_eth = *ethhdr;
    new_eth->smac_ = my_mac;

    IpHdr* new_iphdr = (IpHdr*)(buf + sizeof(EthHdr));
    std::memcpy(new_iphdr, iphdr, iphdr_len);
    new_iphdr->total_length = htons(iphdr_len + tcphdr_len);
    new_iphdr->checksum = 0;
    new_iphdr->checksum = checksum((uint16_t*)new_iphdr, iphdr_len);

    TcpHdr* new_tcphdr = (TcpHdr*)((uint8_t*)new_iphdr + iphdr_len);
    std::memcpy(new_tcphdr, tcphdr, tcphdr_len);
    new_tcphdr->seq_ = htonl(ntohl(tcphdr->seq_) + data_len);
    new_tcphdr->flags_ = TcpHdr::RST | TcpHdr::ACK;
    new_tcphdr->win_ = 0;
    new_tcphdr->urp_ = 0;
    new_tcphdr->sum_ = 0;

    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t zero;
        uint8_t proto;
        uint16_t len;
    } pseudo;
    pseudo.src   = new_iphdr->sip_;
    pseudo.dst   = new_iphdr->dip_;
    pseudo.zero  = 0;
    pseudo.proto = IPPROTO_TCP;
    pseudo.len   = htons(tcphdr_len);

    std::vector<uint8_t> psd_buf(sizeof(pseudo) + tcphdr_len);
    std::memcpy(psd_buf.data(), &pseudo, sizeof(pseudo));
    std::memcpy(psd_buf.data() + sizeof(pseudo), new_tcphdr, tcphdr_len);
    new_tcphdr->sum_ = checksum((uint16_t*)psd_buf.data(), psd_buf.size());

    pcap_sendpacket(pcap, buf, total_len);
}

void send_backward_packet(const IpHdr* iphdr, const TcpHdr* tcphdr, int data_len) {
    int iphdr_len  = iphdr->header_len();
    int tcphdr_len = tcphdr->header_len();
    int total_len  = iphdr_len + tcphdr_len;

    uint8_t buf[1500] = {};

    IpHdr* new_iphdr = (IpHdr*)buf;
    std::memcpy(new_iphdr, iphdr, iphdr_len);
    new_iphdr->sip_          = iphdr->dip_;
    new_iphdr->dip_          = iphdr->sip_;
    new_iphdr->total_length  = htons(total_len);
    new_iphdr->checksum      = 0;
    new_iphdr->checksum      = checksum((uint16_t*)new_iphdr, iphdr_len);

    TcpHdr* new_tcphdr = (TcpHdr*)(buf + iphdr_len);
    std::memcpy(new_tcphdr, tcphdr, tcphdr_len);
    new_tcphdr->sport_ = tcphdr->dport_;
    new_tcphdr->dport_ = tcphdr->sport_;
    new_tcphdr->seq_   = tcphdr->ack_;
    new_tcphdr->ack_   = htonl(ntohl(tcphdr->seq_) + data_len);
    new_tcphdr->flags_ = TcpHdr::RST | TcpHdr::ACK;
    new_tcphdr->win_   = 0;
    new_tcphdr->urp_   = 0;
    new_tcphdr->sum_   = 0;

    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t zero;
        uint8_t proto;
        uint16_t len;
    } pseudo;
    pseudo.src   = new_iphdr->sip_;
    pseudo.dst   = new_iphdr->dip_;
    pseudo.zero  = 0;
    pseudo.proto = IPPROTO_TCP;
    pseudo.len   = htons(tcphdr_len);

    std::vector<uint8_t> psd_buf(sizeof(pseudo) + tcphdr_len);
    std::memcpy(psd_buf.data(), &pseudo, sizeof(pseudo));
    std::memcpy(psd_buf.data() + sizeof(pseudo), new_tcphdr, tcphdr_len);
    new_tcphdr->sum_ = checksum((uint16_t*)psd_buf.data(), psd_buf.size());

    int rawsock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (rawsock < 0) { perror("socket"); return; }

    int value = 1;
    setsockopt(rawsock, IPPROTO_IP, IP_HDRINCL, &value, sizeof(value));

    struct sockaddr_in dst_addr;
    dst_addr.sin_family      = AF_INET;
    dst_addr.sin_addr.s_addr = new_iphdr->dip_;

    if (sendto(rawsock, buf, total_len, 0, (struct sockaddr*)&dst_addr, sizeof(dst_addr)) < 0) {
        perror("sendto");
    }
    close(rawsock);
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        usage();
        return 0;
    }

    std::string dev       = argv[1];
    std::string serv_name = argv[2];

    get_my_mac(dev, &my_mac);

    std::map<Key, std::string> segments;

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* pcap = pcap_open_live(dev.c_str(), BUFSIZ, 1, 1, errbuf);
    if (!pcap) { fprintf(stderr, "%s\n", errbuf); return -1; }

    struct pcap_pkthdr* header;
    const u_char* packet;

    while (true) {
        int res = pcap_next_ex(pcap, &header, &packet);
        if (res != 1) continue;

        const EthHdr* ethhdr = (EthHdr*)packet;
        if (ntohs(ethhdr->type_) != EthHdr::Ip4) continue;

        const IpHdr* iphdr = (IpHdr*)(packet + sizeof(EthHdr));
        if (iphdr->protocol != IPPROTO_TCP) continue;
        int iphdr_len = iphdr->header_len();

        const TcpHdr* tcphdr = (TcpHdr*)((uint8_t*)iphdr + iphdr_len);
        int tcphdr_len = tcphdr->header_len();

        int data_len = ntohs(iphdr->total_length) - iphdr_len - tcphdr_len;
        if (data_len <= 0) continue;

        const uint8_t* data = (const uint8_t*)tcphdr + tcphdr_len;

        Key key{ iphdr->sip_, ntohs(tcphdr->sport_), iphdr->dip_, ntohs(tcphdr->dport_) };

        std::string& seg = segments[key];

        if (seg.empty()) {
            if (data_len < 6 || data[0] != 0x16 || data[5] != 0x01) continue;
        }

        seg.append((const char*)data, data_len);

        std::string sni = extract_sni((const uint8_t*)seg.data(), seg.size());

        if (!sni.empty()) {
            std::cout << "Extracted SNI: " << sni << std::endl;

            segments.erase(key);

            if (sni.find(serv_name) != std::string::npos) {
                std::cout << "Blocking  forward -> " << iphdr->dip() << ":" << ntohs(tcphdr->dport_) << std::endl;
                std::cout << "Blocking backward -> " << iphdr->sip() << ":" << ntohs(tcphdr->sport_) << std::endl;
                send_forward_packet(pcap, ethhdr, iphdr, tcphdr, data_len);
                send_backward_packet(iphdr, tcphdr, data_len);
                printf("BLOCKED!\n");
            }
        }
    }

    pcap_close(pcap);
    return 0;
}
