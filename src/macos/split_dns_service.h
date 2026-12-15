#pragma once

// Локальный split-DNS для macOS.
//
// Зачем: домены профиля перехватываются через /etc/resolver/<домен>
// (nameserver 127.0.0.1 + port <этот порт>). Резолвер пересылает запрос
// в DNS туннеля и выдаёт A-ответ браузеру только после того, как хелпер
// подтвердил маршрут для каждого адреса через текущий utun. Иначе свежий
// адрес CDN попадал в таблицу маршрутов позже первого пакета и трафик
// уходил напрямую — в блокировку провайдера.
//
// Привилегий не требует: маршруты ставит хелпер по файлам сессии
// (route-requests.txt -> route-acked.txt), политика — в route-policy.txt.

#include "split_dns_core.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace neoroute::split_dns {

struct ServiceOptions
{
    std::string sessionDir;
    std::vector<std::string> domains; // канонические домены профиля
    std::string upstream = "8.8.8.8";
    int routeAckTimeoutMs = 2500;
};

class Service
{
public:
    Service() = default;
    ~Service() { stop(); }
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    bool start(const ServiceOptions& options, std::string* error)
    {
        stop();
        if (options.sessionDir.empty() || options.domains.empty()) {
            if (error) *error = "не заданы каталог сессии или домены";
            return false;
        }
        options_ = options;

        /* macOS mDNSResponder трактует port из /etc/resolver как signed
         * 16-bit (scutil показывает 55287 как -10249), поэтому стандартный
         * ephemeral-порт >32767 ломает системное разрешение доменов.
         * Выбираем свободный порт ниже 32768 и занимаем его и UDP, и TCP. */
        bool bound = false;
        for (int attempt = 0; attempt < 128 && !bound; ++attempt) {
            const unsigned candidate =
                20000u + (static_cast<unsigned>(::getpid()) * 7919u + static_cast<unsigned>(attempt) * 104729u) % 12760u;
            udp_ = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (udp_ < 0) continue;
            struct sockaddr_in addr {};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(static_cast<uint16_t>(candidate));
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::bind(udp_, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0) {
                ::close(udp_);
                udp_ = -1;
                continue;
            }
            tcp_ = ::socket(AF_INET, SOCK_STREAM, 0);
            if (tcp_ >= 0) {
                int one = 1;
                ::setsockopt(tcp_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                struct sockaddr_in taddr = addr;
                if (::bind(tcp_, reinterpret_cast<struct sockaddr*>(&taddr), sizeof taddr) != 0
                    || ::listen(tcp_, 8) != 0) {
                    ::close(tcp_);
                    tcp_ = -1;
                }
            }
            if (tcp_ < 0) {
                ::close(udp_);
                udp_ = -1;
                continue;
            }
            struct sockaddr_in actual {};
            socklen_t len = sizeof actual;
            if (::getsockname(udp_, reinterpret_cast<struct sockaddr*>(&actual), &len) != 0) {
                ::close(udp_); ::close(tcp_);
                udp_ = -1; tcp_ = -1;
                continue;
            }
            port_ = ntohs(actual.sin_port);
            if (port_ > 0 && port_ < 32768) bound = true;
            else {
                ::close(udp_); ::close(tcp_);
                udp_ = -1; tcp_ = -1;
            }
        }
        if (!bound) {
            if (error) *error = "bind 127.0.0.1: нет свободного порта <32768";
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
        if (udp_ >= 0) { ::close(udp_); udp_ = -1; }
        if (tcp_ >= 0) { ::close(tcp_); tcp_ = -1; }
        port_ = 0;
    }

    unsigned short port() const { return port_; }

private:
    bool eligible(const std::string& name) const
    {
        std::string lowered = name;
        for (char& c : lowered) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
        if (!lowered.empty() && lowered.back() == '.') lowered.pop_back();
        for (const std::string& raw : options_.domains) {
            // В правилах профиля «*.example.com» означает и сам домен, и все
            // поддомены (см. SplitRules::canonical_domain). Не сравниваем
            // DNS-имя с литеральной звёздочкой.
            const std::string base = raw.rfind("*.", 0) == 0 ? raw.substr(2) : raw;
            if (lowered.size() < base.size()) continue;
            if (lowered == base) return true;
            const size_t off = lowered.size() - base.size();
            if (lowered.compare(off, base.size(), base) == 0 && lowered[off - 1] == '.') return true;
        }
        return false;
    }

    // Каталог готов принимать маршруты: скрипт уже записал политику и туннель.
    bool tunnelReady() const
    {
        std::ifstream policy(options_.sessionDir + "/route-policy.txt");
        return policy.good();
    }

    // Запрос на маршруты для всего набора адресов сразу и ожидание
    // подтверждений: пакетом быстрее, чем по одному (у CDN до 8 адресов).
    bool ensureRoutes(const std::vector<std::string>& ips)
    {
        if (ips.empty()) return true;
        {
            std::ofstream out(options_.sessionDir + "/route-requests.txt",
                std::ios::app | std::ios::binary);
            if (!out) return false;
            for (const std::string& ip : ips) out << ip << '\n';
        }
        const auto deadline = std::chrono::steady_clock::now()
            + std::chrono::milliseconds(options_.routeAckTimeoutMs);
        std::vector<bool> done(ips.size(), false);
        while (std::chrono::steady_clock::now() < deadline) {
            bool missing = false;
            {
                std::ifstream acked(options_.sessionDir + "/route-acked.txt");
                std::string line;
                while (std::getline(acked, line)) {
                    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
                    for (size_t i = 0; i < ips.size(); ++i)
                        if (!done[i] && line == ips[i]) done[i] = true;
                }
            }
            for (size_t i = 0; i < ips.size(); ++i)
                if (!done[i]) missing = true;
            if (!missing) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            if (!running_.load()) return false;
        }
        return false;
    }

    std::optional<Bytes> exchange(Transport transport, const Bytes& query)
    {
        const int fd = ::socket(AF_INET, transport == Transport::tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
        if (fd < 0) return std::nullopt;
        struct sockaddr_in dst {};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(53);
        ::inet_pton(AF_INET, options_.upstream.c_str(), &dst.sin_addr);
        struct timeval tv { 2, 0 };
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        Bytes result;
        if (transport == Transport::tcp) {
            if (::connect(fd, reinterpret_cast<struct sockaddr*>(&dst), sizeof dst) != 0) {
                ::close(fd);
                return std::nullopt;
            }
            uint8_t len[2] = { uint8_t(query.size() >> 8), uint8_t(query.size() & 0xff) };
            if (::send(fd, len, 2, 0) != 2 || ::send(fd, query.data(), query.size(), 0)
                    != static_cast<ssize_t>(query.size())) {
                ::close(fd);
                return std::nullopt;
            }
            uint8_t hdr[2] = {};
            if (::recv(fd, hdr, 2, MSG_WAITALL) != 2) { ::close(fd); return std::nullopt; }
            const size_t need = (size_t(hdr[0]) << 8) | hdr[1];
            result.resize(need);
            if (need && ::recv(fd, result.data(), need, MSG_WAITALL) != static_cast<ssize_t>(need)) {
                ::close(fd);
                return std::nullopt;
            }
        } else {
            if (::sendto(fd, query.data(), query.size(), 0,
                    reinterpret_cast<struct sockaddr*>(&dst), sizeof dst)
                != static_cast<ssize_t>(query.size())) {
                ::close(fd);
                return std::nullopt;
            }
            result.resize(4096);
            const ssize_t n = ::recv(fd, result.data(), result.size(), 0);
            if (n <= 0) { ::close(fd); return std::nullopt; }
            result.resize(static_cast<size_t>(n));
        }
        ::close(fd);
        return result;
    }

    static Bytes refusedOrNodata(const Bytes& query)
    {
        // NOERROR без ответов: браузер сразу идёт по A-записи.
        Bytes out(12, 0);
        if (query.size() >= 2) { out[0] = query[0]; out[1] = query[1]; }
        out[2] = static_cast<uint8_t>(0x80 | (query.size() > 2 ? query[2] & 1 : 0));
        out[3] = 0x80; // QR=1, RA=1, NOERROR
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

    Bytes handle(const Bytes& query)
    {
        if (query.size() < 12) return {};
        const std::string name = qname(query);
        if (name.empty() || !eligible(name)) return refusedOrNodata(query);
        if (!tunnelReady()) {
            // Туннель ещё не поднят: не выдаём адреса, по которым нет маршрута.
            Bytes out = refusedOrNodata(query);
            if (out.size() > 3) out[3] = 0x82; // SERVFAIL
            return out;
        }
        const uint16_t type = qtype(query);
        if (type != 1) return refusedOrNodata(query); // AAAA/HTTPS/SVCB → NODATA
        return answer(query,
            [this](const std::string& n) { return eligible(n); },
            [this](Transport t, const Bytes& q) -> std::optional<Bytes> { return exchange(t, q); },
            [this](const std::vector<IPv4>& ips) {
                std::vector<std::string> texts;
                texts.reserve(ips.size());
                for (const IPv4& ip : ips) {
                    char text[16] = {};
                    std::snprintf(text, sizeof text, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
                    texts.emplace_back(text);
                }
                return ensureRoutes(texts);
            });
    }

    void loop()
    {
        while (running_.load()) {
            struct pollfd fds[2] = { { udp_, POLLIN, 0 }, { tcp_, POLLIN, 0 } };
            const int ready = ::poll(fds, tcp_ >= 0 ? 2 : 1, 250);
            if (ready <= 0) continue;
            if (fds[0].revents & POLLIN) {
                uint8_t buf[4096];
                struct sockaddr_in peer {};
                socklen_t plen = sizeof peer;
                const ssize_t n = ::recvfrom(udp_, buf, sizeof buf, 0,
                    reinterpret_cast<struct sockaddr*>(&peer), &plen);
                if (n > 0) {
                    Bytes query(buf, buf + n);
                    Bytes reply = handle(query);
                    if (!reply.empty())
                        ::sendto(udp_, reply.data(), reply.size(), 0,
                            reinterpret_cast<struct sockaddr*>(&peer), plen);
                }
            }
            if (tcp_ >= 0 && (fds[1].revents & POLLIN)) {
                const int client = ::accept(tcp_, nullptr, nullptr);
                if (client >= 0) {
                    struct timeval tv { 2, 0 };
                    ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                    uint8_t hdr[2] = {};
                    if (::recv(client, hdr, 2, MSG_WAITALL) == 2) {
                        const size_t need = (size_t(hdr[0]) << 8) | hdr[1];
                        if (need > 0 && need < 4096) {
                            std::vector<uint8_t> q(need);
                            if (::recv(client, q.data(), need, MSG_WAITALL) == static_cast<ssize_t>(need)) {
                                Bytes reply = handle(Bytes(q.begin(), q.end()));
                                if (!reply.empty()) {
                                    const uint8_t len[2] = { uint8_t(reply.size() >> 8),
                                        uint8_t(reply.size() & 0xff) };
                                    ::send(client, len, 2, 0);
                                    ::send(client, reply.data(), reply.size(), 0);
                                }
                            }
                        }
                    }
                    ::close(client);
                }
            }
        }
    }

    ServiceOptions options_;
    std::atomic<bool> running_ { false };
    std::thread worker_;
    int udp_ = -1;
    int tcp_ = -1;
    unsigned short port_ = 0;
};

} // namespace neoroute::split_dns
