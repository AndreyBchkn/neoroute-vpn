#include "nethelper.h"

#include <QHostAddress>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <windns.h>

#include <cstring>

namespace
{

unsigned long g_last_route_error = 0;

/* Undocumented but stable helper exported by dnsapi.dll */
struct DNS_CACHE_ENTRY
{
    struct DNS_CACHE_ENTRY* pNext;
    PWSTR pszName;
    WORD wType;
    WORD wDataLength;
    DWORD dwFlags;
};

typedef DWORD(WINAPI* DnsGetCacheDataTableFn)(DNS_CACHE_ENTRY**);

DnsGetCacheDataTableFn cache_table_fn()
{
    static DnsGetCacheDataTableFn fn = []() -> DnsGetCacheDataTableFn {
        HMODULE dns = GetModuleHandleW(L"dnsapi.dll");
        if (dns == nullptr) {
            dns = LoadLibraryW(L"dnsapi.dll");
        }
        if (dns == nullptr) {
            return nullptr;
        }
        return reinterpret_cast<DnsGetCacheDataTableFn>(GetProcAddress(dns, "DnsGetCacheDataTable"));
    }();
    return fn;
}

QString from_wide(const wchar_t* text)
{
    return QString::fromWCharArray(text);
}

bool make_prefix(const QString& ip, int length, SOCKADDR_INET* out)
{
    const QHostAddress address(ip);
    if (address.isNull()) {
        return false;
    }
    std::memset(out, 0, sizeof(SOCKADDR_INET));
    out->si_family = AF_INET;
    out->Ipv4.sin_family = AF_INET;
    out->Ipv4.sin_addr.s_addr = htonl(address.toIPv4Address());
    Q_UNUSED(length);
    return true;
}

} // namespace

namespace NetHelper
{

quint32 interface_index_for_ip(const QString& ip)
{
    QHostAddress wanted(ip);
    if (wanted.isNull()) {
        return 0;
    }
    const quint32 target = wanted.toIPv4Address();

    PMIB_IPADDRTABLE table = nullptr;
    ULONG size = 0;
    if (GetIpAddrTable(nullptr, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) {
        return 0;
    }
    table = static_cast<PMIB_IPADDRTABLE>(malloc(size));
    if (table == nullptr) {
        return 0;
    }
    quint32 result = 0;
    if (GetIpAddrTable(table, &size, FALSE) == NO_ERROR) {
        for (DWORD i = 0; i < table->dwNumEntries; i++) {
            if (ntohl(table->table[i].dwAddr) == target) {
                result = table->table[i].dwIndex;
                break;
            }
        }
    }
    free(table);
    return result;
}

bool delete_default_route_on(quint32 ifindex)
{
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR) {
        return false;
    }
    bool removed = false;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.InterfaceIndex != ifindex) {
            continue;
        }
        if (row.DestinationPrefix.Prefix.si_family != AF_INET) {
            continue;
        }
        if (row.DestinationPrefix.PrefixLength == 0) {
            if (DeleteIpForwardEntry2(const_cast<PMIB_IPFORWARD_ROW2>(&row)) == NO_ERROR) {
                removed = true;
            }
        }
    }
    FreeMibTable(table);
    return removed;
}

bool add_prefix_route(quint32 ifindex, const QString& prefix, const QString& next_hop)
{
    QString network = prefix;
    int length = 32;
    const int slash = network.indexOf(QLatin1Char('/'));
    if (slash > 0) {
        length = network.mid(slash + 1).toInt();
        network = network.left(slash);
    }
    if (length < 1 || length > 32) {
        return false;
    }

    const QHostAddress address(network);
    if (address.isNull()) {
        return false;
    }

    /* Legacy API works reliably for IPv4 on Wintun adapters */
    MIB_IPFORWARDROW row;
    ZeroMemory(&row, sizeof(row));
    row.dwForwardDest = htonl(address.toIPv4Address());
    row.dwForwardMask = length == 32 ? 0xFFFFFFFFu : htonl(0xFFFFFFFFu << (32 - length));
    row.dwForwardIfIndex = ifindex;
    row.dwForwardProto = MIB_IPPROTO_NETMGMT;
    row.dwForwardType = MIB_IPROUTE_TYPE_DIRECT;
    row.dwForwardMetric1 = 1;

    if (!next_hop.isEmpty()) {
        const QHostAddress gateway(next_hop);
        if (gateway.isNull()) {
            return false;
        }
        row.dwForwardNextHop = htonl(gateway.toIPv4Address());
        row.dwForwardType = MIB_IPROUTE_TYPE_INDIRECT;
    }

    const DWORD rc = CreateIpForwardEntry(&row);
    g_last_route_error = rc;
    return rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS;
}
bool add_host_route(quint32 ifindex, const QString& ip, const QString& next_hop)
{
    return add_prefix_route(ifindex, ip, next_hop);
}

bool delete_host_route(quint32 ifindex, const QString& ip)
{
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);

    QHostAddress address(ip);
    if (address.isNull()) {
        return false;
    }
    NET_LUID luid;
    if (ConvertInterfaceIndexToLuid(ifindex, &luid) == NO_ERROR) {
        row.InterfaceLuid = luid;
    }
    row.InterfaceIndex = ifindex;
    row.DestinationPrefix.Prefix.si_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(address.toIPv4Address());
    row.DestinationPrefix.PrefixLength = 32;
    row.NextHop.si_family = AF_INET;
    row.NextHop.Ipv4.sin_family = AF_INET;

    return DeleteIpForwardEntry2(&row) == NO_ERROR;
}

bool physical_default_route(quint32* ifindex, QString* gateway)
{
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR) {
        return false;
    }

    bool found = false;
    quint32 best_metric = 0xFFFFFFFF;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.DestinationPrefix.Prefix.si_family != AF_INET || row.DestinationPrefix.PrefixLength != 0) {
            continue;
        }
        if (row.NextHop.si_family != AF_INET) {
            continue;
        }
        const quint32 next = ntohl(row.NextHop.Ipv4.sin_addr.s_addr);
        if (next == 0) {
            continue; /* on-link default of the VPN adapter */
        }
        const quint32 metric = row.Metric;
        if (metric < best_metric) {
            best_metric = metric;
            if (ifindex != nullptr) {
                *ifindex = row.InterfaceIndex;
            }
            if (gateway != nullptr) {
                *gateway = QHostAddress(next).toString();
            }
            found = true;
        }
    }
    FreeMibTable(table);
    return found;
}

QStringList cached_names()
{
    QStringList result;
    const DnsGetCacheDataTableFn fn = cache_table_fn();
    if (fn == nullptr) {
        return result;
    }

    DNS_CACHE_ENTRY* entries = nullptr;
    if (fn(&entries) != ERROR_SUCCESS || entries == nullptr) {
        return result;
    }

    for (DNS_CACHE_ENTRY* entry = entries; entry != nullptr; entry = entry->pNext) {
        if (entry->pszName == nullptr) {
            continue;
        }
        const QString name = from_wide(entry->pszName).trimmed().toLower();
        if (!name.isEmpty() && !result.contains(name)) {
            result << name;
        }
        if (result.size() >= 5000) {
            break;
        }
    }
    return result;
}

QStringList cached_addresses(const QString& name)
{
    QStringList result;
    if (name.isEmpty()) {
        return result;
    }

    PDNS_RECORD records = nullptr;
    const std::wstring wide = name.toStdWString();
    const DNS_STATUS status = DnsQuery_W(wide.c_str(), DNS_TYPE_A,
                                         DNS_QUERY_NO_WIRE_QUERY,
                                         nullptr, &records, nullptr);
    if (status != ERROR_SUCCESS) {
        return result;
    }

    for (PDNS_RECORD record = records; record != nullptr; record = record->pNext) {
        if (record->wType == DNS_TYPE_A) {
            const QHostAddress address(record->Data.A.IpAddress);
            const QString text = address.toString();
            if (!text.isEmpty() && !result.contains(text)) {
                result << text;
            }
        }
    }
    DnsRecordListFree(records, DnsFreeRecordList);
    return result;
}

unsigned long last_route_error()
{
    return g_last_route_error;
}

} // namespace NetHelper








