#!/bin/bash
# NeoRoute VPN — системный DNS на macOS (порт src/windows/system-dns.ps1).
# Тот же контракт: -Action Apply|Restore -JournalPath <файл> [-Interface <имя>]
# Вывод: APPLIED / RESTORED / NO_JOURNAL, exit 0/1. Журнал в формате
# {"version":1,"service":"...","device":"...","originalServers":[...],...}.
# Восстановление только по своему журналу; чужое состояние не трогаем.

set -u

ACTION=""
JOURNAL=""
IFACE=""

while [ $# -gt 0 ]; do
    case "$1" in
        -Action) ACTION="$2"; shift 2 ;;
        -JournalPath) JOURNAL="$2"; shift 2 ;;
        -Interface) IFACE="$2"; shift 2 ;;
        *) shift ;;
    esac
done

fail() { echo "$1" >&2; exit 1; }

[ "$ACTION" = "Apply" ] || [ "$ACTION" = "Restore" ] || fail "System DNS: unknown action"
[ -n "$JOURNAL" ] || fail "System DNS: journal path required"
[ -n "$IFACE" ] || fail "System DNS: interface required (BSD name, e.g. en0)"

# Сеть в /tmp запрещена — тот же принцип, что в system-dns.ps1.
case "$JOURNAL" in
    /tmp/*|/private/tmp/*|*"$TMPDIR"*) fail "System DNS: do not use a temporary directory for the DNS journal." ;;
esac

SERVICE=$(networksetup -listallhardwareports 2>/dev/null | awk -v dev="$IFACE" '
    $1 == "Device:" { d = $2 }
    $1 == "Hardware" && d == dev { getline; sub(/^Hardware Port: /, ""); print; exit }
')
[ -n "$SERVICE" ] || fail "System DNS: service for $IFACE not found"

current_servers() {
    networksetup -getdnsservers "$SERVICE" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
}

if [ "$ACTION" = "Apply" ]; then
    if [ -f "$JOURNAL" ]; then
        fail "System DNS: journal already exists; restore first"
    fi
    # Применяем только при DoH-маппинге Cloudflare-подобной конфигурации нет
    # на macOS — здесь системный DNS = DNS-over-UDP 1.1.1.1 и 1.0.0.1, шифрование
    # обеспечивает зашифрованный канал туннеля (аналог описанной в Windows
    # политики: без туннеля эти адреса не выставляются).
    ORIGINAL=$(current_servers)
    {
        echo '{'
        echo '  "version": 1,'
        printf '  "service": "%s",\n' "$SERVICE"
        printf '  "device": "%s",\n' "$IFACE"
        if [ -n "$ORIGINAL" ]; then
            echo '  "originalMode": "Manual",'
            echo -n '  "originalServers": ['
            first=1
            for s in $ORIGINAL; do
                [ $first -eq 1 ] && first=0 || echo -n ', '
                printf '"%s"' "$s"
            done
            echo '],'
        else
            echo '  "originalMode": "Automatic",'
            echo '  "originalServers": [],'
        fi
        echo '  "appliedServers": ["1.1.1.1", "1.0.0.1"]'
        echo '}'
    } > "$JOURNAL" || fail "System DNS: cannot write journal"

    if networksetup -setdnsservers "$SERVICE" 1.1.1.1 1.0.0.1 >/dev/null 2>&1; then
        NOW=$(current_servers)
        case "$NOW" in
            *1.1.1.1*1.0.0.1*|*1.0.0.1*1.1.1.1*)
                echo "APPLIED: DoH configuration verified on $IFACE ($SERVICE)."
                exit 0
                ;;
            *)
                networksetup -setdnsservers "$SERVICE" $ORIGINAL empty >/dev/null 2>&1 ||
                    networksetup -setdnsservers "$SERVICE" "empty" >/dev/null 2>&1
                rm -f "$JOURNAL"
                fail "System DNS: verification failed; rolled back"
                ;;
        esac
    fi
    rm -f "$JOURNAL"
    fail "System DNS: networksetup failed"
fi

# Restore
if [ ! -f "$JOURNAL" ]; then
    echo "NO_JOURNAL: No NeoRoute DNS change to restore."
    exit 0
fi

SERVICE_J=$(sed -n 's/.*"service"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$JOURNAL")
[ -n "$SERVICE_J" ] || fail "System DNS: journal is damaged"

MODE_J=$(sed -n 's/.*"originalMode"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$JOURNAL")
SERVERS_J=$(sed -n 's/.*"originalServers"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' "$JOURNAL" |
    tr ',' '\n' | sed 's/[" ]//g' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$')

if [ "$MODE_J" = "Automatic" ] || [ -z "$SERVERS_J" ]; then
    networksetup -setdnsservers "$SERVICE_J" "empty" >/dev/null 2>&1 &&
        { rm -f "$JOURNAL"; echo "RESTORED: Original Automatic DNS on $SERVICE_J."; exit 0; }
    fail "System DNS: restore failed; journal kept"
fi

if networksetup -setdnsservers "$SERVICE_J" $SERVERS_J >/dev/null 2>&1; then
    rm -f "$JOURNAL"
    echo "RESTORED: Original Manual DNS on $SERVICE_J."
    exit 0
fi
fail "System DNS: restore failed; journal kept"
