#pragma once

// Windows-аналог макосевого split-DNS.
//
// Зачем: приложения (в т.ч. WebView2/WhatsApp, Chrome, Firefox через DoH)
// резолвят адреса CDN своими средствами и подключаются к ним раньше, чем
// маршрут через туннель появляется в таблице. Такой адрес уходит напрямую
// и попадает под блокировку провайдера — «фото не грузятся», «видео висит».
//
// Механика как на macOS:
//   домены профиля → NRPT-правило Windows → DNS-запрос на 127.0.0.1:53;
//   локальный резолвер спрашивает DNS туннеля, ставит /32-маршрут для
//   каждого A-ответа и только после этого отдаёт ответ клиенту.
//
// Модуль привилегий не требует сверх обычных прав администратора, которые
// уже есть у приложения при подключении VPN.

#include "../macos/split_dns_core.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace neoroute::split_dns_win {

using neoroute::split_dns::Bytes;
using neoroute::split_dns::IPv4;
using neoroute::split_dns::Transport;
using neoroute::split_dns::answer;

struct Options
{
    std::vector<std::string> domains;   // канонические домены профиля
    std::vector<std::string> upstreams { "8.8.8.8", "8.8.4.4" };  // DNS туннеля
    std::vector<std::string> directUpstreams;  // DNS провайдера для остальных имён
    /* Необязательный DoH-резолвер: если задан, им спрашиваем первым —
     * провайдер фильтрует DNS, а HTTPS на 443 обычно доступен. */
    std::function<std::optional<Bytes>(const Bytes&)> doh;
    unsigned tunnelIfIndex = 0;         // индекс интерфейса туннеля
    unsigned directIfIndex = 0;         // индекс физического интерфейса
    int routeCheckRetries = 20;         // по 25 мс
};

class Service
{
public:
    ~Service() { stop(); }

    bool start(const Options& options, std::string* error)
    {
        stop();
        options_ = options;
        if (options_.domains.empty() || options_.tunnelIfIndex == 0) {
            if (error) *error = "нет доменов профиля или индекса туннеля";
            return false;
        }
        if (options_.directUpstreams.empty() && options_.directIfIndex != 0) {
            options_.directUpstreams = readAdapterDns(options_.directIfIndex);
        }
        if (options_.directUpstreams.empty()) {
            if (error) *error = "не удалось узнать DNS провайдера — системный DNS не переключаем";
            return false;
        }
        WSADATA data {};
        if (::WSAStartup(MAKEWORD(2, 2), &data) != 0) {
            if (error) *error = "WSAStartup";
            return false;
        }
        udp_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (udp_ == INVALID_SOCKET) {
            if (error) *error = "socket";
            return false;
        }
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(udp_, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0) {
            ::closesocket(udp_);
            udp_ = INVALID_SOCKET;
            if (error) *error = "bind 127.0.0.1:53 (порт занят?)";
            return false;
        }
        running_.store(true);
        worker_ = std::thread([this] { loop(); });
        return true;
    }

    void stop()
    {
        running_.store(false);
        if (worker_.joinable()) worker_.join();
        if (udp_ != INVALID_SOCKET) {
            ::closesocket(udp_);
            udp_ = INVALID_SOCKET;
        }
    }

    unsigned short port() const { return 53; }

private:
    // DNS-серверы адаптера (по ifIndex) — чтобы не-профильные имена
    // разрешались как раньше, через провайдера.
    static std::vector<std::string> readAdapterDns(unsigned ifIndex)
    {
        std::vector<std::string> out;
        ULONG size = 0;
        if (::GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST
                | GAA_FLAG_SKIP_UNICAST, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW)
            return out;
        std::vector<uint8_t> buffer(size);
        auto* addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        if (::GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST
                | GAA_FLAG_SKIP_UNICAST, nullptr, addresses, &size) != NO_ERROR)
            return out;
        for (auto* adapter = addresses; adapter; adapter = adapter->Next) {
            if (adapter->IfIndex != ifIndex) continue;
            for (auto* dns = adapter->FirstDnsServerAddress; dns; dns = dns->Next) {
                if (dns->Address.lpSockaddr->sa_family != AF_INET) continue;
                char text[INET_ADDRSTRLEN] = {};
                const auto* v4 = reinterpret_cast<struct sockaddr_in*>(dns->Address.lpSockaddr);
                if (::inet_ntop(AF_INET, &v4->sin_addr, text, sizeof text)) out.emplace_back(text);
            }
        }
        return out;
    }

    bool eligible(const std::string& name) const
    {
        std::string lowered = name;
        for (char& c : lowered) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
        if (!lowered.empty() && lowered.back() == '.') lowered.pop_back();
        for (const std::string& raw : options_.domains) {
            std::string base = raw;
            /* Правило "*.example.com" покрывает и сам домен example.com:
             * иначе Chrome на адресе без www получает отказ провайдера. */
            if (base.rfind("*.", 0) == 0) base.erase(0, 2);
            for (char& c : base) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
            if (base.empty() || lowered.size() < base.size()) continue;
            if (lowered == base) return true;
            const size_t off = lowered.size() - base.size();
            if (lowered.compare(off, base.size(), base) == 0 && lowered[off - 1] == '.') return true;
        }
        return false;
    }

    static std::string qname(const Bytes& q)
    {
        std::string name;
        size_t off = 12;
        while (off < q.size() && q[off]) {
            const size_t len = q[off];
            if (off + 1 + len > q.size()) return {};
            if (!name.empty()) name.push_back('.');
            name.append(reinterpret_cast<const char*>(&q[off + 1]), len);
            off += 1 + len;
        }
        return name;
    }

    static uint16_t qtype(const Bytes& q)
    {
        size_t off = 12;
        while (off < q.size() && q[off]) off += 1 + q[off];
        off += 1;
        if (off + 2 > q.size()) return 0;
        return static_cast<uint16_t>((q[off] << 8) | q[off + 1]);
    }

    static Bytes nodata(const Bytes& query, uint8_t rcode)
    {
        Bytes out(12, 0);
        if (query.size() >= 2) { out[0] = query[0]; out[1] = query[1]; }
        out[2] = static_cast<uint8_t>(0x80 | (query.size() > 2 ? query[2] & 1 : 0));
        out[3] = static_cast<uint8_t>(0x80 | rcode);
        if (query.size() > 12) {
            size_t end = 12;
            while (end < query.size() && query[end]) end += 1 + query[end];
            end += 1 + 4;
            if (end <= query.size()) {
                out[5] = 1;
                out.insert(out.end(), query.begin() + 12, query.begin() + end);
            }
        }
        return out;
    }

    // Маршрут к адресу уже идёт через туннель?
    bool routedViaTunnel(uint32_t ip) const
    {
        struct sockaddr_in dest {};
        dest.sin_family = AF_INET;
        dest.sin_addr.s_addr = htonl(ip);
        struct sockaddr_in src {};
        MIB_IPFORWARD_ROW2 row {};
        SOCKADDR_INET srcAddr {};
        if (::GetBestRoute2(nullptr, 0, nullptr, reinterpret_cast<SOCKADDR_INET*>(&dest), 0, &row, &srcAddr) != NO_ERROR)
            return false;
        (void)src;
        return row.InterfaceIndex == options_.tunnelIfIndex;
    }

    bool addTunnelRoute(const std::string& ip)
    {
        char cmd[256];
        std::snprintf(cmd, sizeof cmd,
            "netsh interface ipv4 add route %s/32 %u 0.0.0.0 store=active >nul 2>&1",
            ip.c_str(), options_.tunnelIfIndex);
        const int rc = ::system(cmd);
        for (int i = 0; i < options_.routeCheckRetries; ++i) {
            struct in_addr a {};
            ::inet_pton(AF_INET, ip.c_str(), &a);
            if (routedViaTunnel(ntohl(a.s_addr))) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        (void)rc;
        return false;
    }

    std::optional<Bytes> exchange(Transport transport, const Bytes& query,
        const std::vector<std::string>& servers)
    {
        for (const std::string& upstream : servers) {
            const SOCKET fd = ::socket(AF_INET, transport == Transport::tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
            if (fd == INVALID_SOCKET) continue;
            DWORD timeout = 2000;
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout);
            struct sockaddr_in dst {};
            dst.sin_family = AF_INET;
            dst.sin_port = htons(53);
            ::inet_pton(AF_INET, upstream.c_str(), &dst.sin_addr);
            Bytes result;
            bool ok = false;
            if (transport == Transport::tcp) {
                if (::connect(fd, reinterpret_cast<struct sockaddr*>(&dst), sizeof dst) == 0) {
                    const uint8_t len[2] = { uint8_t(query.size() >> 8), uint8_t(query.size() & 0xff) };
                    if (::send(fd, reinterpret_cast<const char*>(len), 2, 0) == 2
                        && ::send(fd, reinterpret_cast<const char*>(query.data()),
                               static_cast<int>(query.size()), 0) == static_cast<int>(query.size())) {
                        uint8_t hdr[2] = {};
                        if (::recv(fd, reinterpret_cast<char*>(hdr), 2, MSG_WAITALL) == 2) {
                            const size_t need = (size_t(hdr[0]) << 8) | hdr[1];
                            result.resize(need);
                            ok = need > 0
                                && ::recv(fd, reinterpret_cast<char*>(result.data()),
                                       static_cast<int>(need), MSG_WAITALL) == static_cast<int>(need);
                        }
                    }
                }
            } else {
                if (::sendto(fd, reinterpret_cast<const char*>(query.data()),
                        static_cast<int>(query.size()), 0,
                        reinterpret_cast<struct sockaddr*>(&dst), sizeof dst) == static_cast<int>(query.size())) {
                    result.resize(4096);
                    const int n = ::recv(fd, reinterpret_cast<char*>(result.data()),
                        static_cast<int>(result.size()), 0);
                    if (n > 0) {
                        result.resize(static_cast<size_t>(n));
                        ok = true;
                    }
                }
            }
            ::closesocket(fd);
            if (ok) return result;
        }
        return std::nullopt;
    }

    Bytes handle(const Bytes& query)
    {
        if (query.size() < 12) return {};
        const std::string name = qname(query);
        if (name.empty()) return nodata(query, 1);
        const bool profileName = eligible(name);
        const uint16_t type = qtype(query);
        /* DoH спрашиваем первым: фильтрация провайдера обходится через 443. */
        if (options_.doh) {
            if (auto viaDoh = options_.doh(query)) return *viaDoh;
        }
        if (!profileName) {
            // Не наш домен: спрашиваем DNS провайдера, без установки маршрутов.
            if (!options_.directUpstreams.empty()) {
                const auto reply = exchange(Transport::udp, query, options_.directUpstreams);
                if (reply && reply->size() > 12) {
                    /* Фильтрация провайдера выглядит по-разному: «имени нет»
                     * (rcode 3) либо «успех без записей» (rcode 0, 0 ответов).
                     * Любой такой ответ считаем подозрительным и переспрашиваем
                     * через туннель (Google DNS). */
                    const uint8_t rcode = uint8_t((*reply)[3] & 0x0F);
                    const unsigned answers = (unsigned((*reply)[6]) << 8) | unsigned((*reply)[7]);
                    if (rcode == 0 && answers > 0) return *reply;
                } else if (reply) {
                    return *reply;
                }
                if (!reply) {
                    const auto tcpReply = exchange(Transport::tcp, query, options_.directUpstreams);
                    if (tcpReply && tcpReply->size() > 3 && (uint8_t((*tcpReply)[3]) & 0x0F) != 3)
                        return *tcpReply;
                }
            }
            // Провайдер не дал ответа или сказал «нет» — пробуем через туннель.
            const auto tunnelReply = exchange(Transport::udp, query, options_.upstreams);
            if (tunnelReply) return *tunnelReply;
            const auto tunnelTcp = exchange(Transport::tcp, query, options_.upstreams);
            if (tunnelTcp) return *tunnelTcp;
            return nodata(query, 2);
        }
        if (type != 1) return nodata(query, 0); // AAAA/HTTPS — без адресов
        return answer(query,
            [this](const std::string& n) { return eligible(n); },
            [this](Transport t, const Bytes& q) -> std::optional<Bytes> {
                return exchange(t, q, options_.upstreams);
            },
            [this](const std::vector<IPv4>& ips) {
                for (const IPv4& ip : ips) {
                    char text[16] = {};
                    std::snprintf(text, sizeof text, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
                    if (!routedViaTunnel((uint32_t(ip[0]) << 24) | (uint32_t(ip[1]) << 16)
                            | (uint32_t(ip[2]) << 8) | uint32_t(ip[3]))) {
                        if (!addTunnelRoute(text)) return false;
                    }
                }
                return true;
            });
    }

    void loop()
    {
        while (running_.load()) {
            struct timeval tv { 0, 250000 };
            fd_set set;
            FD_ZERO(&set);
            FD_SET(udp_, &set);
            const int ready = ::select(0, &set, nullptr, nullptr, &tv);
            if (ready <= 0) continue;
            uint8_t buffer[4096];
            struct sockaddr_in peer {};
            int peerLen = sizeof peer;
            const int n = ::recvfrom(udp_, reinterpret_cast<char*>(buffer), sizeof buffer, 0,
                reinterpret_cast<struct sockaddr*>(&peer), &peerLen);
            if (n <= 0) continue;
            Bytes query(buffer, buffer + n);
            Bytes reply = handle(query);
            if (!reply.empty())
                ::sendto(udp_, reinterpret_cast<const char*>(reply.data()),
                    static_cast<int>(reply.size()), 0,
                    reinterpret_cast<struct sockaddr*>(&peer), peerLen);
        }
    }

    Options options_;
    std::atomic<bool> running_ { false };
    std::thread worker_;
    SOCKET udp_ = INVALID_SOCKET;
};

} // namespace neoroute::split_dns_win
