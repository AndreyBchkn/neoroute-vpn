// NeoRoute VPN — привилегированный хелпер для macOS.
// Запускается launchd от root (socket activation: /var/run/neoroute-helper.sock).
// Протокол — построчный, без JSON:
//   HELLO 1
//   SESSION <каталог сессии>
//   SCRIPT <путь к доверенному скрипту>
//   ARGS <аргумент>            (повторяется)
//   ENV <KEY>=<значение>       (повторяется, пробел после ENV входит в значение)
//   ENVS_END
//   GO
// Ответ: stdout/stderr ребёнка напрямую в сокет, затем "EXIT <код>".
// Отдельно: "PING" -> "PONG <версия>".
// VPN-команды (openconnect CLI от root):
//   START_VPN <server> <cert> <key> <script> <sessionDir>
//   STOP_VPN  <sessionDir>
//   VPN_STATUS <sessionDir>
//
// Безопасность v1 (задокументировано, усиление в этапе 3):
//  - путь к скрипту обязан начинаться с префикса из доверенного списка
//    (/Library/Application Support/NeoRoute/helper.conf, по одному префиксу
//    в строке; по умолчанию только бандл приложения в /Applications);
//  - каталог сессии обязан существовать и содержать session.json;
//  - соединение только по локальному unix-сокету, uid клиента пишется в лог.

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/uio.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <syslog.h>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <cerrno>

namespace {

constexpr const char* kVersion = "1.0";
constexpr const char* kDefaultTrustPrefix =
    "/Applications/NeoRoute VPN.app/Contents/Resources/";

#if 0 // Unreviewed DNS prototype: intentionally excluded from the helper.
// ---------- Локальный DNS-форвардер (аналог dnscache-routes.ps1) ----------
// Слушает UDP 127.0.0.1:53, пересылает запросы через туннельный DNS и
// МГНОВЕННО добавляет /32-маршрут для каждого A-ответа. Устраняет гонку
// DNS-ротации CDN: маршрут появляется до первого пакета браузера.

namespace dnswatch {

std::mutex g_mutex;              // защищает состояние ниже
std::string g_tunnelIp;          // адрес туннеля (source bind)
std::string g_tunnelDev;         // utunN (для маршрутов)
std::string g_upstreamDns;       // DNS туннеля (по умолчанию 8.8.8.8)
bool g_running = false;
int g_clientUdp = -1;            // сокет 127.0.0.1:53

// Разбор DNS-ответа: извлекает A-записи (IPv4) из сырого пакета.
std::vector<uint32_t> parseARecords(const uint8_t* buf, ssize_t len)
{
    std::vector<uint32_t> out;
    if (len < 12) return out;
    const int qd = (buf[4] << 8) | buf[5];
    const int an = (buf[6] << 8) | buf[7];
    size_t off = 12;
    auto skipName = [&](void) -> bool {
        while (off < static_cast<size_t>(len)) {
            const uint8_t l = buf[off];
            if (l == 0) { ++off; return true; }
            if ((l & 0xC0) == 0xC0) { off += 2; return true; }
            off += 1 + l;
        }
        return false;
    };
    for (int i = 0; i < qd && off < static_cast<size_t>(len); ++i) {
        if (!skipName()) return out;
        off += 4; // qtype + qclass
    }
    for (int i = 0; i < an && off + 10 <= static_cast<size_t>(len); ++i) {
        if (!skipName()) return out;
        if (off + 10 > static_cast<size_t>(len)) return out;
        const uint16_t type = (buf[off] << 8) | buf[off + 1];
        const uint16_t rdlen = (buf[off + 8] << 8) | buf[off + 9];
        off += 10;
        if (type == 1 && rdlen == 4 && off + 4 <= static_cast<size_t>(len)) {
            uint32_t ip = (uint32_t(buf[off]) << 24) | (uint32_t(buf[off+1]) << 16)
                | (uint32_t(buf[off+2]) << 8) | uint32_t(buf[off+3]);
            out.push_back(ip);
        }
        off += rdlen;
    }
    return out;
}

void addHostRoute(uint32_t ip)
{
    struct in_addr a {};
    a.s_addr = htonl(ip);
    char ipStr[INET_ADDRSTRLEN] = {};
    ::inet_ntop(AF_INET, &a, ipStr, sizeof ipStr);
    std::string cmd = "route add -host '" + std::string(ipStr) +
        "' -interface '" + g_tunnelDev + "' >/dev/null 2>&1";
    ::system(cmd.c_str());
}

// Поток-обработчик: один на запрос (простая модель, нагрузка мала).
void handleDnsQuery(int udpFd, const sockaddr_in& client, const uint8_t* query, ssize_t qlen)
{
    if (qlen <= 0 || qlen > 9000) return;
    // Уходящий сокет привязан к адресу туннеля: DNS-сервер видит VPN-выход.
    int up = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (up < 0) return;
    std::string upIp = g_upstreamDns.empty() ? "8.8.8.8" : g_upstreamDns;
    struct sockaddr_in dst {};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    ::inet_pton(AF_INET, upIp.c_str(), &dst.sin_addr);
    if (!g_tunnelIp.empty()) {
        struct in_addr src {};
        ::inet_pton(AF_INET, g_tunnelIp.c_str(), &src);
        ::bind(up, reinterpret_cast<struct sockaddr*>(&src), sizeof src);
    }
    ::sendto(up, query, qlen, 0, reinterpret_cast<struct sockaddr*>(&dst), sizeof dst);

    // Ждём ответ до 3 с.
    struct pollfd pfd { up, POLLIN, 0 };
    if (::poll(&pfd, 1, 3000) <= 0) { ::close(up); return; }
    uint8_t answer[9000];
    const ssize_t alen = ::recv(up, answer, sizeof answer, 0);
    ::close(up);
    if (alen <= 0) return;

    // Отдаём ответ клиенту с адреса нашего локального сокета.
    ::sendto(udpFd, answer, alen, 0,
        reinterpret_cast<const struct sockaddr*>(&client), sizeof client);

    // Маршруты для ответов — мгновенно (суть фикса).
    for (uint32_t ip : parseARecords(answer, alen)) {
        addHostRoute(ip);
    }
}

void dnsThread()
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return;
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0) {
        syslog(LOG_ERR, "DNS: bind 127.0.0.1:53 failed");
        return;
    }
    g_clientUdp = fd;
    syslog(LOG_INFO, "DNS forwarder started on 127.0.0.1:53");
    for (;;) {
        if (!g_running) break;
        struct sockaddr_in client {};
        socklen_t clen = sizeof client;
        uint8_t query[9000];
        const ssize_t n = ::recvfrom(fd, query, sizeof query, 0,
            reinterpret_cast<struct sockaddr*>(&client), &clen);
        if (n <= 0) continue;
        std::thread(handleDnsQuery, fd, client, query, n).detach();
    }
    ::close(fd);
}

} // namespace dnswatch

// Команды управления DNS-форвардером из скрипта (через сокет хелпера):
//   DNS_START <tunnelIp> <tunnelDev> [upstreamDns]
//   DNS_STOP
void dnsStart(const std::vector<std::string>& args)
{
    std::lock_guard<std::mutex> lock(dnswatch::g_mutex);
    dnswatch::g_tunnelIp = args.size() > 0 ? args[0] : std::string();
    dnswatch::g_tunnelDev = args.size() > 1 ? args[1] : std::string();
    dnswatch::g_upstreamDns = args.size() > 2 ? args[2] : std::string();
    if (!dnswatch::g_running) {
        dnswatch::g_running = true;
        std::thread(dnswatch::dnsThread).detach();
    }
    dprintf(client_placeholder_fixme(), "DNS_OK\n");
}

void dnsStop()
{
    std::lock_guard<std::mutex> lock(dnswatch::g_mutex);
    dnswatch::g_running = false;
    if (dnswatch::g_clientUdp >= 0) {
        // Закрытие сокета прерывает recvfrom в потоке.
        ::shutdown(dnswatch::g_clientUdp, SHUT_RDWR);
        dnswatch::g_clientUdp = -1;
    }
    syslog(LOG_INFO, "DNS forwarder stopped");
}

#endif

std::vector<std::string> trustPrefixes()
{
    std::vector<std::string> out;
    out.push_back(kDefaultTrustPrefix);
    std::ifstream in("/Library/Application Support/NeoRoute/helper.conf");
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (!line.empty() && line[0] != '#') out.push_back(line);
    }
    return out;
}

bool trusted(const std::string& script, const std::vector<std::string>& prefixes)
{
    // Канонизируем путь (убирает "..", символические ссылки вроде /var -> /private/var).
    char resolved[PATH_MAX];
    if (::realpath(script.c_str(), resolved) == nullptr) return false;
    const std::string canon(resolved);
    for (const std::string& p : prefixes) {
        char pResolved[PATH_MAX];
        if (::realpath(p.c_str(), pResolved) != nullptr
            && canon.compare(0, strlen(pResolved), pResolved) == 0) {
            return true;
        }
        if (canon.compare(0, p.size(), p) == 0) return true;
    }
    return false;
}

std::string readLine(int fd, std::string& buffer)
{
    for (;;) {
        const size_t pos = buffer.find('\n');
        if (pos != std::string::npos) {
            std::string line = buffer.substr(0, pos);
            buffer.erase(0, pos + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return line;
        }
        char chunk[4096];
        const ssize_t n = ::read(fd, chunk, sizeof chunk);
        if (n <= 0) return std::string();
        buffer.append(chunk, static_cast<size_t>(n));
        if (buffer.size() > 1024 * 1024) return std::string(); // защита от потопа
    }
}

// Возвращает fd сокета launchd (LISTEN_FDS), либо -1.
int launchdSocket()
{
    const char* fds = ::getenv("LISTEN_FDS");
    const char* first = ::getenv("LISTEN_FDS_FIRST_FD");
    if (!fds || std::strcmp(fds, "0") == 0) return -1;
    const int count = std::atoi(fds);
    if (count < 1) return -1;
    const int base = first ? std::atoi(first) : 3;
    return base;
}

struct Request {
    std::string session;
    std::string script;
    std::vector<std::string> args;
    std::map<std::string, std::string> env;
};

// Выполняет доверенный скрипт: вывод ребёнка уходит прямо в сокет (fd client),
// затем "EXIT <код>".
void runScript(int client, const Request& req)
{
    const pid_t pid = ::fork();
    if (pid < 0) {
        dprintf(client, "EXIT -1\n");
        return;
    }
    if (pid == 0) {
        ::dup2(client, STDOUT_FILENO);
        ::dup2(client, STDERR_FILENO);
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>("/bin/bash"));
        argv.push_back(const_cast<char*>(req.script.c_str()));
        for (const std::string& a : req.args)
            argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        // Чистая база окружения + перенаправленные переменные openconnect.
        ::setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin", 1);
        ::setenv("HOME", "/var/root", 1);
        ::setenv("NEO_ROUTE_SESSION_DIR", req.session.c_str(), 1);
        for (const auto& kv : req.env) ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
        ::execv("/bin/bash", argv.data());
        _exit(127);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    dprintf(client, "EXIT %d\n", code);
}

// ---------- VPN: openconnect CLI от root ----------

std::string openconnectBinary()
{
    // Конфиг: одна строка — путь к openconnect; по умолчанию brew.
    std::ifstream in("/Library/Application Support/NeoRoute/openconnect.conf");
    std::string line;
    if (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (!line.empty()) return line;
    }
    /* По умолчанию — CLI внутри бандла приложения (Linux/macOS-сборка
     * переносит его в Resources/bin). Homebrew-путь остаётся резервным
     * для разработческих копий на машине сборки. */
    const char* bundled =
        "/Applications/NeoRoute VPN.app/Contents/Resources/bin/openconnect";
    if (::access(bundled, X_OK) == 0) return bundled;
    return "/usr/local/Cellar/openconnect/9.21/bin/openconnect";
}

pid_t readVpnPid(const std::string& session)
{
    std::ifstream in(session + "/openconnect.pid");
    pid_t pid = 0;
    in >> pid;
    return pid;
}

// ---------- Динамические маршруты CDN (по DNS-ответам приложения) ----------
//
// Резолвер приложения (непривилегированный) пишет запрошенные адреса в
// <session>/route-requests.txt и ждёт подтверждения в
// <session>/route-acked.txt. Здесь — единственная точка, где маршрут
// реально добавляется от root: политика берётся из
// <session>/route-policy.txt (туннель, VPN-сервер, no-route, локальная сеть).

namespace routes {

struct Net {
    uint32_t net = 0;
    uint32_t mask = 0;
};

struct Policy {
    std::string utun;
    std::vector<Net> blocked;
    bool valid() const { return utun.rfind("utun", 0) == 0 && utun.size() > 4; }
};

inline bool ip2int(const std::string& s, uint32_t& out)
{
    struct in_addr a {};
    if (::inet_pton(AF_INET, s.c_str(), &a) != 1) return false;
    out = ntohl(a.s_addr);
    return true;
}

inline bool parseCidr(const std::string& c, Net& out)
{
    const size_t slash = c.find('/');
    if (slash == std::string::npos) return false;
    uint32_t ip = 0;
    if (!ip2int(c.substr(0, slash), ip)) return false;
    const std::string lenStr = c.substr(slash + 1);
    if (lenStr.empty() || lenStr.size() > 2) return false;
    for (char ch : lenStr)
        if (ch < '0' || ch > '9') return false;
    const int len = std::stoi(lenStr);
    if (len < 0 || len > 32) return false;
    const uint32_t mask = len == 0 ? 0u : (0xFFFFFFFFu << (32 - len));
    out.net = ip & mask;
    out.mask = mask;
    return true;
}

inline bool loadPolicy(const std::string& dir, Policy& p)
{
    std::ifstream in(dir + "/route-policy.txt");
    if (!in) return false;
    Policy fresh;
    std::string line;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        std::istringstream is(line);
        std::string key;
        is >> key;
        if (key == "utun") {
            is >> fresh.utun;
        } else if (key == "protected" || key == "tunnel" || key == "server") {
            std::string cidr;
            while (is >> cidr) {
                Net n;
                if (parseCidr(cidr, n)) fresh.blocked.push_back(n);
            }
        }
    }
    if (!fresh.valid()) return false;
    p = fresh;
    return true;
}

inline bool isBlocked(const Policy& p, uint32_t ip)
{
    for (const Net& n : p.blocked)
        if ((ip & n.mask) == n.net) return true;
    return false;
}

// Демон стартует с SIGCHLD=SIG_IGN (дети не должны становиться зомби), из-за
// чего waitpid/pclose никогда не возвращаются. Поэтому внешние команды
// запускаем через fork+exec и НЕ ждём их: результат проверяем повторным
// запросом таблицы маршрутов.
inline pid_t spawnArgv(const std::vector<std::string>& args, int stdoutFd)
{
    const pid_t pid = ::fork();
    if (pid != 0) {
        if (stdoutFd >= 0) ::close(stdoutFd);
        return pid;
    }
    if (stdoutFd >= 0) {
        ::dup2(stdoutFd, STDOUT_FILENO);
        ::close(stdoutFd);
    }
    const int devNull = ::open("/dev/null", O_RDWR);
    if (devNull >= 0) {
        ::dup2(devNull, STDIN_FILENO);
        ::dup2(devNull, STDERR_FILENO);
        ::close(devNull);
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const std::string& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    _exit(127);
}

// Запуск с перехватом stdout (без ожидания завершения).
inline std::string captureArgv(const std::vector<std::string>& args)
{
    int fds[2] = { -1, -1 };
    if (::pipe(fds) != 0) return {};
    if (spawnArgv(args, fds[1]) <= 0) {
        ::close(fds[0]);
        return {};
    }
    std::string out;
    char buffer[512];
    for (;;) {
        const ssize_t got = ::read(fds[0], buffer, sizeof buffer);
        if (got <= 0) break;
        out.append(buffer, static_cast<size_t>(got));
        if (out.size() > 65536) break;
    }
    ::close(fds[0]);
    return out;
}

// «route -n get <ip>» → имя интерфейса (пустая строка, если не удалось).
inline std::string routeInterface(const std::string& ip)
{
    const std::string out = captureArgv({ "/sbin/route", "-n", "get", ip });
    const size_t pos = out.find("interface:");
    if (pos == std::string::npos) return {};
    std::istringstream is(out.substr(pos + 10));
    std::string dev;
    is >> dev;
    return dev;
}

inline void appendFile(const std::string& path, const std::string& line)
{
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    const std::string data = line + "\n";
    ssize_t ignored = ::write(fd, data.data(), data.size());
    (void)ignored;
    ::close(fd);
}

inline bool applyHostRoute(const std::string& ip, const std::string& utun)
{
    if (routeInterface(ip) == utun) return true;
    spawnArgv({ "/sbin/route", "-n", "add", "-host", ip, "-interface", utun }, -1);
    for (int i = 0; i < 8; ++i) {
        usleep(40000);
        if (routeInterface(ip) == utun) return true;
        if (i == 3) // маршрут уже был через другой интерфейс — меняем
            spawnArgv({ "/sbin/route", "-n", "change", "-host", ip, "-interface", utun }, -1);
    }
    return false;
}

// Живой агент одной сессии: опрашивает route-requests.txt и подтверждает
// установленные маршруты в route-acked.txt.
class Agent {
public:
    void start(const std::string& dir)
    {
        stop();
        // Подтверждения прежнего запуска не должны выглядеть как новые.
        ::unlink((dir + "/route-acked.txt").c_str());
        ::unlink((dir + "/route-denied.txt").c_str());
        {
            std::lock_guard<std::mutex> lock(m_);
            m_dir = dir;
            m_offset = 0;
        }
        m_stop.store(false);
        m_thread = std::thread([this] { loop(); });
    }

    void stop()
    {
        m_stop.store(true);
        if (m_thread.joinable()) m_thread.join();
    }

private:
    void loop()
    {
        while (!m_stop.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            std::string dir;
            {
                std::lock_guard<std::mutex> lock(m_);
                dir = m_dir;
            }
            if (dir.empty()) continue;
            Policy p;
            if (!loadPolicy(dir, p)) continue;
            std::ifstream req(dir + "/route-requests.txt");
            if (!req) continue;
            req.seekg(0, std::ios::end);
            const std::streamoff size = req.tellg();
            std::streamoff offset = 0;
            {
                std::lock_guard<std::mutex> lock(m_);
                offset = m_offset;
            }
            if (size < offset) offset = 0; // файл пересоздан
            if (size == offset) continue;
            req.seekg(offset);
            std::string line;
            std::streamoff consumed = offset;
            std::vector<std::string> batch;
            std::vector<std::string> pending;
            while (std::getline(req, line)) {
                consumed += static_cast<std::streamoff>(line.size()) + 1;
                while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
                uint32_t ip = 0;
                if (!ip2int(line, ip)) continue;
                if (isBlocked(p, ip)) {
                    appendFile(dir + "/route-denied.txt", line);
                    continue;
                }
                batch.push_back(line);
                if (routeInterface(line) != p.utun) {
                    spawnArgv({ "/sbin/route", "-n", "add", "-host", line, "-interface", p.utun }, -1);
                    pending.push_back(line);
                } else {
                    appendFile(dir + "/route-acked.txt", line);
                    appendFile(dir + "/owned-routes.txt", p.utun + " " + line + "/32");
                }
            }
            // Пакетная проверка: ждём появления маршрутов для всего набора,
            // а не по одному адресу — иначе большие ответы CDN не успевают.
            for (int round = 0; round < 12 && !pending.empty(); ++round) {
                usleep(50000);
                std::vector<std::string> still;
                for (const std::string& ip : pending) {
                    if (routeInterface(ip) == p.utun) {
                        appendFile(dir + "/route-acked.txt", ip);
                        appendFile(dir + "/owned-routes.txt", p.utun + " " + ip + "/32");
                    } else {
                        still.push_back(ip);
                    }
                }
                pending = std::move(still);
                if (round == 5) {
                    for (const std::string& ip : pending)
                        spawnArgv({ "/sbin/route", "-n", "change", "-host", ip, "-interface", p.utun }, -1);
                }
            }
            for (const std::string& ip : pending)
                appendFile(dir + "/route-denied.txt", ip);
            {
                std::lock_guard<std::mutex> lock(m_);
                m_offset = consumed;
            }
        }
    }

    std::mutex m_;
    std::thread m_thread;
    std::atomic<bool> m_stop { true };
    std::string m_dir;
    std::streamoff m_offset = 0;
};

inline Agent& agent()
{
    static Agent instance;
    return instance;
}

} // namespace routes

// START_VPN: запускает openconnect от root, detached; лог в сессии.
void startVpn(int client, const std::vector<std::string>& args)
{
    if (args.size() < 5) { dprintf(client, "START_FAIL -1\n"); return; }
    const std::string& server = args[0];
    const std::string& cert = args[1];
    const std::string& key = args[2];
    const std::string& script = args[3];
    const std::string& session = args[4];
    /* Вход по логину/паролю: GUI передаёт cert/key = "-" и две последние
     * строки username/password. Пароль не попадает в argv openconnect —
     * только в stdin дочернего процесса (--passwd-on-stdin). */
    const bool passwordAuth = cert == "-" && key == "-" && args.size() >= 7;
    std::string authUser;
    std::string authPassword;
    if (passwordAuth) {
        /* base64: пароль или логин со значением "GO" иначе оборвали бы
         * разбор строк протокола; заодно не бинарные данные в сокете. */
        auto decode64 = [](const std::string& in) -> std::string {
            static const std::string table =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            if (in.empty() || in.size() % 4 != 0 || in.size() > 4096) return std::string();
            std::string out;
            out.reserve(in.size() * 3 / 4);
            unsigned int val = 0;
            int bits = 0;
            for (char c : in) {
                if (c == '=') break;
                const size_t idx = table.find(c);
                if (idx == std::string::npos) return std::string();
                val = (val << 6) | static_cast<unsigned int>(idx);
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    out.push_back(static_cast<char>((val >> bits) & 0xff));
                }
            }
            return out;
        };
        authUser = decode64(args[5]);
        authPassword = decode64(args[6]);
        if (authUser.empty() || authPassword.empty()) {
            dprintf(client, "START_FAIL -1\n");
            return;
        }
    }

    // Скрипт выполняется от root — только из доверенных мест.
    if (!trusted(script, trustPrefixes())) { dprintf(client, "START_FAIL -7\n"); return; }
    struct stat st {};
    if (::stat((session + "/session.json").c_str(), &st) != 0) {
        dprintf(client, "START_FAIL -6\n");
        return;
    }

    /* openconnect вызывает скрипт через /bin/sh БЕЗ кавычек: путь с пробелом
     * ("NeoRoute VPN.app") ломается. Копируем доверенный скрипт в путь без
     * пробелов под root-владением и передаём openconnect его. */
    const std::string staged =
        "/Library/PrivilegedHelperTools/ru.neoroute.vpn.vpnc-script.sh";
    {
        /* Скрипты с Windows-машин приходят с CRLF — bash падает на
         * "/bin/bash^M". Чистим \r при копировании. */
        std::ifstream in(script, std::ios::binary);
        std::ostringstream buf;
        buf << in.rdbuf();
        std::string content = buf.str();
        content.erase(std::remove(content.begin(), content.end(), '\r'), content.end());
        /* openconnect не передаёт наше окружение скрипту: вшиваем каталог
         * сессии первой строкой — скрипт читает его до своего fallback'а. */
        std::string header = "NEO_ROUTE_SESSION_DIR='" + session + "'\n"
            "export NEO_ROUTE_SESSION_DIR\n";
        // Сохраняем shebang первой строкой: иначе ядро/OpenConnect не видят
        // интерпретатор и исполняют скрипт через POSIX sh. На macOS bash 3.2
        // в этом режиме не разбирает часть bash-конструкций.
        size_t firstNewline = content.find('\n');
        if (content.compare(0, 2, "#!") == 0 && firstNewline != std::string::npos) {
            content.insert(firstNewline + 1, header);
        } else {
            content.insert(0, header);
        }
        std::ofstream out(staged, std::ios::binary | std::ios::trunc);
        out << content;
        out.close();
        ::chmod(staged.c_str(), 0755);
    }

    /* Предыдущий openconnect этой сессии: сначала корректно гасим (SIGTERM
     * вызывает штатный disconnect-скрипт), затем запускаем новый. */
    const pid_t old = readVpnPid(session);
    if (old > 0 && ::kill(old, 0) == 0) {
        ::kill(old, SIGTERM);
        for (int i = 0; i < 50; ++i) {
            if (::kill(old, 0) != 0) break;
            usleep(100000);
        }
        if (::kill(old, 0) == 0) ::kill(old, SIGKILL);
    }
    int passwordPipe[2] = {-1, -1};
    if (passwordAuth && ::pipe(passwordPipe) != 0) {
        dprintf(client, "START_FAIL -3\n");
        return;
    }
    const pid_t pid = ::fork();
    if (pid < 0) { dprintf(client, "START_FAIL -3\n"); return; }
    if (pid == 0) {
        if (passwordAuth) {
            ::close(passwordPipe[1]);
            ::dup2(passwordPipe[0], STDIN_FILENO);
            ::close(passwordPipe[0]);
        }
        const std::string logPath = session + "/openconnect.log";
        const int logFd = ::open(logPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        ::dup2(logFd, STDOUT_FILENO);
        ::dup2(logFd, STDERR_FILENO);
        ::close(client);
        ::setsid();
        std::ostringstream pidPath;
        pidPath << session << "/openconnect.pid";
        std::ofstream pidOut(pidPath.str());
        pidOut << ::getpid() << "\n";
        /* Без close() буфер не сбрасывается до execl — pid-файл оставался
         * пустым, и хелпер считал процесс остановленным. */
        pidOut.close();
        // cert/key лежат в каталоге сессии (созданы приложением, 0600).
        if (passwordAuth) {
            std::string userOpt = "--user=" + authUser;
            ::execl(openconnectBinary().c_str(), "openconnect",
                userOpt.c_str(),
                "--passwd-on-stdin",
                "--script", staged.c_str(),
                server.c_str(), static_cast<char*>(nullptr));
        } else {
            ::execl(openconnectBinary().c_str(), "openconnect",
                "--certificate", cert.c_str(),
                "--sslkey", key.c_str(),
                "--script", staged.c_str(),
                server.c_str(), static_cast<char*>(nullptr));
        }
        _exit(127);
    }
    if (passwordAuth) {
        ::close(passwordPipe[0]);
        std::string line = authPassword;
        line.push_back('\n');
        const char* p = line.data();
        size_t left = line.size();
        while (left > 0) {
            const ssize_t n = ::write(passwordPipe[1], p, left);
            if (n <= 0) break;
            p += n;
            left -= static_cast<size_t>(n);
        }
        ::close(passwordPipe[1]);
        // Пароль больше не нужен в родительском процессе Helper.
        std::fill(authPassword.begin(), authPassword.end(), '\0');
    }
    dprintf(client, "START_OK %d\n", (int)pid);
    routes::agent().start(session);
}

// Скрипт disconnect может не успеть убрать scoped-резолверы, если его
// убили по таймауту. Уборка по журналу сессии — страховка: без неё
// /etc/resolver/* остаются и ломают DNS после отключения.
void cleanupSessionResolvers(const std::string& session)
{
    const std::string marker = "# NeoRoute VPN macOS resolver v1";
    std::ifstream journal(session + "/owned-routes.resolvers");
    if (!journal) return;
    std::string path;
    while (std::getline(journal, path)) {
        while (!path.empty() && (path.back() == '\r' || path.back() == ' ')) path.pop_back();
        if (path.rfind("/etc/resolver/", 0) != 0) continue;
        // Журнал — не единственное доказательство владения: файл мог быть
        // заменён пользователем/другой программой. Чужой файл не удаляем.
        std::ifstream candidate(path);
        std::string firstLine;
        if (!std::getline(candidate, firstLine)) continue;
        if (!firstLine.empty() && firstLine.back() == '\r') firstLine.pop_back();
        bool legacy = false;
        if (firstLine != marker && path.rfind("/etc/resolver/", 0) == 0) {
            // Старый файл 1.0.10 — только простые nameserver/port из журнала
            // этой же сессии. Файлы с чужими параметрами не трогаем.
            legacy = true;
            std::string line;
            while (std::getline(candidate, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty()) continue;
                if (line.rfind("nameserver ", 0) != 0 && line.rfind("port ", 0) != 0) {
                    legacy = false; break;
                }
            }
            if (legacy && firstLine.rfind("nameserver ", 0) != 0) legacy = false;
        }
        if (firstLine != marker && !legacy) continue;
        ::unlink(path.c_str());
    }
    journal.close();
    ::unlink((session + "/owned-routes.resolvers").c_str());
}

// STOP_VPN: SIGTERM (openconnect штатно зовёт скрипт disconnect), затем KILL.
void stopVpn(int client, const std::string& session)
{
    routes::agent().stop();
    const pid_t pid = readVpnPid(session);
    bool processGone = (pid > 0 && ::kill(pid, 0) != 0 && errno == ESRCH);
    if (pid <= 0 || processGone) {
        cleanupSessionResolvers(session);
        dprintf(client, "STOP_OK none\n");
        return;
    }
    ::kill(pid, SIGTERM);
    for (int i = 0; i < 200; ++i) { // до 20 с: скрипт disconnect + остановка поллера
        if (::kill(pid, 0) != 0 && errno == ESRCH) { processGone = true; break; }
        usleep(100000);
    }
    if (!processGone && ::kill(pid, 0) == 0) {
        ::kill(pid, SIGKILL);
        for (int i = 0; i < 50; ++i) {
            if (::kill(pid, 0) != 0 && errno == ESRCH) { processGone = true; break; }
            usleep(100000);
        }
    }
    ::unlink((session + "/openconnect.pid").c_str());
    cleanupSessionResolvers(session);
    if (!processGone) {
        ::syslog(LOG_ERR, "STOP_VPN timeout pid=%d", (int)pid);
        dprintf(client, "STOP_FAIL timeout %d\n", (int)pid);
        return;
    }
    dprintf(client, "STOP_OK %d\n", (int)pid);
}

// VPN_STATUS: жив ли процесс.
void vpnStatus(int client, const std::string& session)
{
    const pid_t pid = readVpnPid(session);
    if (pid <= 0) {
        dprintf(client, "VPN_STATUS unknown %d\n", (int)pid);
        return;
    }
    const bool alive = ::kill(pid, 0) == 0;
    if (!alive && errno != ESRCH) {
        dprintf(client, "VPN_STATUS unknown %d\n", (int)pid);
        return;
    }
    dprintf(client, "VPN_STATUS %s %d\n", alive ? "running" : "stopped", (int)pid);
}


/* CLEANUP_VPN: гасит осиротевшие процессы openconnect, запущенные нашими
 * скриптами (в том числе от прежних версий). Активная сессия этого хелпера
 * (его прямой потомок) не трогается. */
void cleanupStaleVpn(int client)
{
    const std::string staged = "/Library/PrivilegedHelperTools/ru.neoroute.vpn.vpnc-script.sh";
    const std::string legacy = "ru.topstudia.neoroute.vpnc-script.sh";
    std::vector<pid_t> victims;
    FILE* p = ::popen("/usr/bin/pgrep -fl openconnect 2>/dev/null", "r");
    if (p) {
        char buf[4096];
        while (std::fgets(buf, sizeof(buf), p)) {
            const std::string line(buf);
            const size_t sp = line.find(' ');
            if (sp == std::string::npos) continue;
            const pid_t pid = static_cast<pid_t>(std::atoi(line.substr(0, sp).c_str()));
            if (pid <= 0) continue;
            if (line.find(staged) == std::string::npos && line.find(legacy) == std::string::npos)
                continue;
            /* Пропускаем свои прямые потомки — это активная сессия. */
            bool ours = false;
            FILE* ps = ::popen(("/bin/ps -o ppid= -p " + std::to_string(pid)).c_str(), "r");
            if (ps) {
                char pbuf[64] = {0};
                if (std::fgets(pbuf, sizeof(pbuf), ps)) {
                    const int ppid = std::atoi(pbuf);
                    ours = (ppid == static_cast<int>(::getpid()));
                }
                ::pclose(ps);
            }
            if (!ours) victims.push_back(pid);
        }
        ::pclose(p);
    }
    for (pid_t pid : victims) ::kill(pid, SIGTERM);
    if (!victims.empty()) ::usleep(300000);
    for (pid_t pid : victims) {
        if (::kill(pid, 0) == 0) ::kill(pid, SIGKILL);
    }
    ::syslog(LOG_INFO, "CLEANUP_VPN killed=%d", static_cast<int>(victims.size()));
    dprintf(client, "CLEANED %d\n", static_cast<int>(victims.size()));
}

void handleClient(int client)
{
    // uid клиента — для журнала.
    uid_t uid = 0; gid_t gid = 0;
    ::getpeereid(client, &uid, &gid);
    std::string buffer;
    std::string hello = readLine(client, buffer);
    if (hello == "PING") {
        dprintf(client, "PONG %s\n", kVersion);
        return;
    }
    // VPN-команды: START_VPN/STOP_VPN/VPN_STATUS — аргументы построчно.
    if (hello == "START_VPN") {
        std::vector<std::string> args;
        for (;;) {
            const std::string line = readLine(client, buffer);
            if (line.empty() || line == "GO") break;
            args.push_back(line);
        }
        if (uid != 0) ::syslog(LOG_INFO, "START_VPN uid=%d", (int)uid);
        startVpn(client, args);
        return;
    }
    if (hello == "STOP_VPN") {
        const std::string session = readLine(client, buffer);
        stopVpn(client, session);
        return;
    }
    if (hello == "CLEANUP_VPN") {
        cleanupStaleVpn(client);
        return;
    }
    if (hello == "VPN_STATUS") {
        const std::string session = readLine(client, buffer);
        vpnStatus(client, session);
        return;
    }
    if (hello != "HELLO 1") {
        dprintf(client, "EXIT -2\n");
        return;
    }
    Request req;
    for (;;) {
        const std::string line = readLine(client, buffer);
        if (line.empty()) { dprintf(client, "EXIT -3\n"); return; }
        if (line.rfind("SESSION ", 0) == 0) {
            req.session = line.substr(8);
        } else if (line.rfind("SCRIPT ", 0) == 0) {
            req.script = line.substr(7);
        } else if (line.rfind("ARGS ", 0) == 0) {
            req.args.push_back(line.substr(5));
        } else if (line.rfind("ENV ", 0) == 0) {
            const std::string kv = line.substr(4);
            const size_t eq = kv.find('=');
            if (eq != std::string::npos)
                req.env[kv.substr(0, eq)] = kv.substr(eq + 1);
        } else if (line == "ENVS_END") {
            continue;
        } else if (line == "GO") {
            break;
        }
    }

    // Валидация.
    if (req.session.empty() || req.script.empty()) {
        dprintf(client, "EXIT -4\n");
        return;
    }
    const auto prefixes = trustPrefixes();
    if (!trusted(req.script, prefixes)) {
        dprintf(client, "EXIT -5\n");
        return;
    }
    std::ostringstream marker;
    marker << req.session << "/session.json";
    struct stat st {};
    if (::stat(marker.str().c_str(), &st) != 0) {
        dprintf(client, "EXIT -6\n");
        return;
    }
    ::syslog(LOG_INFO, "client uid=%d script=%s", (int)uid, req.script.c_str());
    runScript(client, req);
}

} // namespace

int main()
{
    ::openlog("neoroute-helper", LOG_PID, LOG_DAEMON);
    /* Дети (openconnect) уходят в отсоединённый полёт: без этого они
     * остаются зомби и держат utun-интерфейсы с маршрутами. */
    ::signal(SIGCHLD, SIG_IGN);
    /* Клиент может закрыть сокет по таймауту (например, STOP_VPN ждёт
     * очистку сотен маршрутов). Без этого daemon падает по SIGPIPE. */
    ::signal(SIGPIPE, SIG_IGN);
    const int listenFd = launchdSocket();
    if (listenFd < 0) {
        // Отладочный запуск без launchd: слушаем заданный путь сами.
        ::unlink("/var/run/neoroute-helper.sock");
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        ::strncpy(addr.sun_path, "/var/run/neoroute-helper.sock", sizeof addr.sun_path - 1);
        ::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr);
        ::chmod("/var/run/neoroute-helper.sock", 0666);
        ::listen(fd, 8);
        syslog(LOG_INFO, "debug listen");
        for (;;) {
            fprintf(stderr, "[helper] ожидание соединения\n");
            const int client = ::accept(fd, nullptr, nullptr);
            fprintf(stderr, "[helper] соединение принято fd=%d\n", client);
            if (client >= 0) { handleClient(client); ::close(client); }
        }
    }
    syslog(LOG_INFO, "helper v%s started via launchd", kVersion);
    for (;;) {
        const int client = ::accept(listenFd, nullptr, nullptr);
        if (client >= 0) { handleClient(client); ::close(client); }
    }
}
