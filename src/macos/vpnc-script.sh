#!/bin/bash
# NeoRoute VPN — маршрутизация macOS.
# Порт src/windows/vpnc-script.js: тот же контракт session.json/context.json,
# тот же план маршрутов (вычитание защищённых), тот же разбор reason.
# Отличия платформы: utun встроен в ядро, домены — через /etc/resolver,
# изученные IP добавляет фоновый поллер (аналог dnscache-routes.ps1).
#
# openconnect вызывает скрипт с env: reason, TUNDEV, INTERNAL_IP4_*,
# CISCO_SPLIT_EXC_* (no-route сервера) и т. д. Скрипт лежит в сессионном
# каталоге рядом с session.json и context.json — путь берётся из $0.

set -u

# Каталог сессии: при запуске через привилегированный хелпер $0 — бандловский
# скрипт, поэтому настоящий каталог передаётся переменной окружения.
SESSION_DIR="${NEO_ROUTE_SESSION_DIR:-}"
if [ -n "$SESSION_DIR" ]; then
    SCRIPT_DIR="$SESSION_DIR"
else
    SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
fi
SESSION_FILE="$SCRIPT_DIR/session.json"
CONTEXT_FILE="$SCRIPT_DIR/context.json"
OWNED_FILE="$SCRIPT_DIR/owned-routes.txt"
RESOLVER_DIR="/etc/resolver"
# Владелец файла определяется только этой меткой, записанной вместе с ним.
# nameserver 127.0.0.1/8.8.8.8 и имя домена не доказывают, что файл наш.
RESOLVER_MARKER="# NeoRoute VPN macOS resolver v1"
POLLER_PID_FILE="$SCRIPT_DIR/poller.pid"
POLLER_LOG="$SCRIPT_DIR/poller.log"

REASON="${reason:-connect}"
TUNDEV="${TUNDEV:-}"
IP4="${INTERNAL_IP4_ADDRESS:-}"
MASK="${INTERNAL_IP4_NETMASK:-255.255.255.255}"
MTU="${INTERNAL_IP4_MTU:-1300}"

log() { echo "$*"; }

die() { log "error: $*"; exit 1; }

# ---------- Разбор session.json без внешних зависимостей (bash 3.2) ----------

session_field() {
    # session_field <ключ> — значение строкового поля верхнего уровня.
    sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$SESSION_FILE" 2>/dev/null | head -n 1
}

session_nets() {
    # Печатает элементы массива "nets": [...], по одному в строке.
    tr -d '\n' < "$SESSION_FILE" 2>/dev/null |
        sed 's/.*"nets"[[:space:]]*:[[:space:]]*\[//' |
        sed 's/\].*//' |
        tr ',' '\n' |
        sed 's/["[:space:]]//g' |
        grep -v '^$'
}

# ---------- Утилиты адресов (POSIX-арифметика, bash 3.2) ----------

mask_bits() {
    # 255.255.255.0 -> 24
    local bits=0 octet
    local IFS='.'
    for octet in $1; do
        case "$octet" in
            255) bits=$((bits + 8)) ;;
            254) bits=$((bits + 7)) ;;
            252) bits=$((bits + 6)) ;;
            248) bits=$((bits + 5)) ;;
            240) bits=$((bits + 4)) ;;
            224) bits=$((bits + 3)) ;;
            192) bits=$((bits + 2)) ;;
            128) bits=$((bits + 1)) ;;
            0) ;;
            *) echo 32; return ;;
        esac
    done
    echo "$bits"
}

ip_to_int() {
    local IFS='.' a b c d
    set -- $1
    a=$1; b=$2; c=$3; d=$4
    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

int_to_ip() {
    echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"
}

net_base() {
    # <ip>/<len> -> адрес сети
    local ip="${1%%/*}" len="${1##*/}"
    if [ "$len" = "$1" ]; then len=32; fi
    local ipint mask
    ipint=$(ip_to_int "$ip")
    if [ "$len" -le 0 ]; then mask=0; else mask=$(( (0xffffffff << (32 - len)) & 0xffffffff )); fi
    int_to_ip $(( ipint & mask ))
}

prefix_of() {
    local x="${1##*/}"
    [ "$x" = "$1" ] && echo 32 || echo "$x"
}

# ---------- План маршрутов (порт buildPlan из vpnc-script.js) ----------

# IPv4 CIDR -> [начало, конец) как целые числа. Bash на macOS 64-битный,
# поэтому крайний диапазон /0 (адрес 2^32) не переполняет арифметику.
cidr_bounds() {
    local net="$1" ip len octet ipint=0 size
    [[ "$net" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]] || return 1
    ip="${net%/*}"
    len="${net##*/}"
    len=$((10#$len))
    [ "$len" -le 32 ] || return 1
    local IFS='.'
    set -- $ip
    [ "$#" -eq 4 ] || return 1
    for octet in "$@"; do
        octet=$((10#$octet))
        [ "$octet" -le 255 ] || return 1
        ipint=$(( (ipint << 8) + octet ))
    done
    size=$((1 << (32 - len)))
    echo "$(( (ipint / size) * size )) $(( (ipint / size) * size + size ))"
}

# Разбить [lo, hi) на минимальные CIDR-префиксы. /0 намеренно не выдают:
# openconnect-git-скрипт не должен забирать весь трафик одним маршрутом.
emit_prefixes() {
    local lo="$1" hi="$2" size bits a b c d
    while [ "$lo" -lt "$hi" ]; do
        size=1
        bits=32
        while [ "$bits" -gt 1 ] && [ $((lo % (size * 2))) -eq 0 ] &&
              [ $((lo + size * 2)) -le "$hi" ]; do
            size=$((size * 2))
            bits=$((bits - 1))
        done
        a=$(( (lo >> 24) & 255 ))
        b=$(( (lo >> 16) & 255 ))
        c=$(( (lo >> 8) & 255 ))
        d=$(( lo & 255 ))
        printf '%s.%s.%s.%s/%s\n' "$a" "$b" "$c" "$d" "$bits"
        lo=$((lo + size))
    done
}

# Вычесть protected из requested на уровне префиксов. Это не временная
# метрика и не надежда на существующий маршрут: из плана туннеля реально
# исключаются диапазоны, а не пересекающиеся подсети остаются системе.
subtract_plan() {
    local requested="$1" protected="$2" n lo hi last cur k a b plo phi
    local count=0
    # OpenConnect запускает vpnc-script через /bin/sh. На macOS это bash 3.2
    # в POSIX-режиме: process substitution (< <(...)) там не разбирается.
    # Сохраняем отсортированные диапазоны во временный файл сессии.
    local ranges="$SCRIPT_DIR/.route-ranges.$$"
    for n in $protected; do
        cidr_bounds "$n" >/dev/null || { echo "invalid protected IPv4 network: $n" >&2; return 1; }
    done
    for n in $protected; do cidr_bounds "$n"; done | sort -n -k1,1 -k2,2 > "$ranges" || {
        rm -f "$ranges"; return 1;
    }
    while read -r lo hi; do
        [ -n "$lo" ] || continue
        last=$count
        if [ "$last" -eq 0 ]; then
            plo[0]="$lo"; phi[0]="$hi"
            count=1
        elif [ "$lo" -le "${phi[$((last - 1))]}" ]; then
            if [ "$hi" -gt "${phi[$((last - 1))]}" ]; then phi[$((last - 1))]="$hi"; fi
        else
            plo[$last]="$lo"; phi[$last]="$hi"
            count=$((last + 1))
        fi
    done < "$ranges"
    for n in $requested; do
        cidr_bounds "$n" >/dev/null || { echo "invalid requested IPv4 network: $n" >&2; return 1; }
    done
    for n in $requested; do cidr_bounds "$n"; done > "$ranges" || {
        rm -f "$ranges"; return 1;
    }
    while read -r lo hi; do
        [ -n "$lo" ] || continue
        cur="$lo"
        for ((k=0; k<count; k++)); do
            a="${plo[$k]}"; b="${phi[$k]}"
            [ "$b" -le "$cur" ] && continue
            [ "$a" -ge "$hi" ] && break
            if [ "$a" -gt "$cur" ]; then
                if [ "$a" -lt "$hi" ]; then emit_prefixes "$cur" "$a"; else emit_prefixes "$cur" "$hi"; fi
            fi
            if [ "$b" -gt "$cur" ]; then cur="$b"; fi
            [ "$cur" -ge "$hi" ] && break
        done
        [ "$cur" -lt "$hi" ] && emit_prefixes "$cur" "$hi"
    done < "$ranges"
    rm -f "$ranges"
}

# desired: сети профиля (only) либо весь IPv4 (all/exclude).
# protected: серверные no-route плюс сети профиля в exclude. Применяемое
# множество = desired минус protected для всех трёх режимов.
build_plan() {
    local mode="$1" requested protected
    case "$mode" in
        only) requested="$(session_nets)" ;;
        all|exclude) requested="0.0.0.0/0" ;;
        *) echo "invalid split mode: $mode" >&2; return 1 ;;
    esac
    protected="$(list_protected "$mode")" || return 1
    subtract_plan "$requested" "$protected" | awk 'NF && !seen[$0]++'
}

list_protected() {
    # Серверные no-route: CISCO_SPLIT_EXC_<i>_ADDR / _MASKLEN.
    # OpenConnect нумерует их с нуля (как и JS-версия скрипта).
    local out="" i=0 count="${CISCO_SPLIT_EXC_COUNT:-}" addr mlen mask
    while : ; do
        if [ -n "$count" ] && [ "$i" -ge "$count" ]; then break; fi
        eval "addr=\${CISCO_SPLIT_EXC_${i}_ADDR:-}"
        eval "mlen=\${CISCO_SPLIT_EXC_${i}_MASKLEN:-}"
        if [ -z "$mlen" ]; then
            eval "mask=\${CISCO_SPLIT_EXC_${i}_MASK:-}"
            [ -n "$mask" ] && mlen="$(mask_bits "$mask")"
        fi
        [ -n "$addr" ] || break
        out="$out $addr/$mlen"
        i=$((i + 1))
    done
    if [ "$1" = "exclude" ]; then
        # В exclude-режиме сети профиля — тоже «защищённые»: они не в туннеле.
        local d base plen
        for d in $(session_nets); do
            base=$(net_base "$d"); plen=$(prefix_of "$d")
            out="$out $base/$plen"
        done
    fi
    echo "$out"
}

# ---------- Контекст (context.json) ----------

write_context() {
    # write_context <ifindex> <mode> <dns-list> <resolver-files> <learned-ips>
    local ifindex="$1" mode="$2" dns="$3" resolvers="$4" learned="$5"
    local tmp="$CONTEXT_FILE.tmp"
    {
        echo '{'
        echo "  \"version\": 1,"
        echo "  \"sessionId\": \"$(session_field sessionId)\","
        echo "  \"tunnelIfIndex\": $(tunnel_ifindex),"
        local dif; dif=$(direct_ifname)
        if [ -n "$dif" ]; then
            echo "  \"directIfIndex\": \"$dif\","
        else
            echo '  "directIfIndex": 0,'
        fi
        echo "  \"directNextHop\": \"$(direct_nexthop)\","
        echo "  \"mode\": \"$mode\","
        echo "  \"dnsServers\": [$dns],"
        echo "  \"resolverFiles\": [$resolvers],"
        echo "  \"learnedIps\": [$learned]"
        echo '}'
    } > "$tmp" && mv "$tmp" "$CONTEXT_FILE"
}

tunnel_ifindex() {
    # macOS не даёт числового ifIndex для utun; C++-сторона на macOS работает
    # с именем интерфейса (строка в context.json, например "utun5").
    [ -n "$TUNDEV" ] && echo "\"$TUNDEV\"" || echo 0
}

direct_ifname() {
    # Возвращаем зафиксированное при connect значение (см. DIRECT_IF).
    echo "${DIRECT_IF:-}"
}

direct_nexthop() {
    echo "${DIRECT_GW:-}"
}

learned_ips_json() {
    local out="" ip first=1
    if [ -f "$SCRIPT_DIR/learned-ips.txt" ]; then
        while read -r ip; do
            [ -n "$ip" ] || continue
            if [ $first -eq 1 ]; then first=0; else out="$out, "; fi
            out="$out\"$ip\""
        done < "$SCRIPT_DIR/learned-ips.txt"
    fi
    echo "$out"
}

# ---------- DNS-серверы туннеля ----------

tunnel_dns_list() {
    local out="" i=0 v
    while : ; do
        i=$((i + 1))
        eval "v=\${INTERNAL_IP4_DNS_${i}:-}"
        if [ -z "$v" ]; then
            [ $i -eq 1 ] && v="${INTERNAL_IP4_DNS:-}"
        fi
        [ -n "$v" ] || break
        if [ -z "$out" ]; then out="$v"; else out="$out $v"; fi
    done
    echo "$out"
}

# ---------- watch-domains из session.json (для резолверов и поллера) ----------

# Домены хранятся не в session.json, а в правилах профиля. Чтобы скрипт был
# самодостаточным, приложение пишет их в session-каталог файлом domains.txt
# (по одному canonical-домену в строке, маски "*.x.y" -> "x.y").
watch_domains() {
    [ -f "$SCRIPT_DIR/domains.txt" ] || return 0
    grep -v '^$' "$SCRIPT_DIR/domains.txt" | sort -u
}

# ---------- Применение ----------

apply_address() {
    # utun — точка-точка: адрес назначается парой с самим собой.
    ifconfig "$TUNDEV" "$IP4" "$IP4" netmask 255.255.255.255 up || die "ifconfig адрес"
    if [ "$MTU" -gt 0 ] 2>/dev/null; then
        ifconfig "$TUNDEV" mtu "$MTU" || log "warning: MTU $MTU не применён"
    fi
    log "address: $IP4 on $TUNDEV mtu=$MTU"
}

record_route() {
    local cidr="$1" reply
    reply=$(LC_ALL=C route -n add -net "$cidr" -interface "$TUNDEV" 2>&1) || return 1
    case "$reply" in *'File exists'*|*'not in table'*|*'writing to routing socket'*) return 1 ;; esac
    local entry="$TUNDEV $cidr"
    grep -Fqx -- "$entry" "$OWNED_FILE" 2>/dev/null || printf '%s\n' "$entry" >> "$OWNED_FILE"
}

route_add_batch() {
    # Пакетное добавление: route add терпит дубли, ошибки собираем в счётчик.
    local added=0 failed=0 line base plen
    for line in "$@"; do
        [ -n "$line" ] || continue
        base="${line%%/*}"; plen="${line##*/}"
        if record_route "$base/$plen"; then
            added=$((added + 1))
        else
            failed=$((failed + 1))
        fi
    done
    log "routes: added=$added failed=$failed"
}

# Старый формат 1.0.10: только nameserver 127.0.0.1 и необязательный port.
# Такой файл можно безопасно обновить новым маркерным (в список возвращаем
# только пути созданных/обновлённых файлов, не предупреждения).
is_legacy_resolver() {
    [ -f "$1" ] || return 1
    awk '
        NF {
            if ($0 ~ /^nameserver[[:space:]]+127\.0\.0\.1$/) { ns=1; next }
            if ($0 ~ /^port[[:space:]]+[0-9]+$/) next
            bad=1
        }
        END { exit !(ns && !bad) }
    ' "$1"
}

apply_resolvers() {
    # /etc/resolver/<домен> — нативный per-domain DNS macOS: запросы по этим
    # доменам уходят на DNS туннеля, остальные — как раньше. Маршруты к самим
    # DNS-серверам добавлены отдельно, иначе запросы утекут мимо туннеля.
    # Если приложение подняло локальный split-DNS (split-dns.port), запросы
    # идут на него: он выдаёт адреса CDN только после установки маршрута.
    local resolvers="" d base first_dns port tmp_resolver
    first_dns=$(tunnel_dns_list | awk '{print $1}')
    [ -n "$first_dns" ] || { echo "warning: DNS туннеля не задан, резолверы не созданы" >&2; return 0; }
    mkdir -p "$RESOLVER_DIR" 2>/dev/null || { echo "warning: нет прав на $RESOLVER_DIR" >&2; return 0; }
    port=""
    if [ -f "$SCRIPT_DIR/split-dns.port" ]; then
        # cat, а не read: файл может быть без завершающего перевода строки.
        port=$(tr -d ' \t\r\n' < "$SCRIPT_DIR/split-dns.port" 2>/dev/null) || port=""
        case "$port" in ''|*[!0-9]*) port="" ;; esac
    fi
    for d in $(watch_domains); do
        # Канонический домен профиля — и есть зона перехвата. Раньше здесь
        # отрезался первый лейбл (${d#*.}), из-за чего для "youtube.com"
        # создавался /etc/resolver/com и ВЕСЬ .com уходил в DNS туннеля.
        base="${d#\*.}"
        case "$base" in
            *.*) ;;
            *) continue ;;   # одиночный лейбл (TLD) перехватывать нельзя
        esac
        local file="$RESOLVER_DIR/$base"
        if [ -n "$port" ]; then
            want=$(printf 'nameserver 127.0.0.1\nport %s' "$port")
        else
            want=$(printf 'nameserver %s' "$first_dns")
        fi
        # Файлы, перечисленные в старом журнале текущей сессии, либо строго
        # соответствующие формату NeoRoute 1.0.10, можно обновить новым
        # маркером. Всё остальное — чужое и не изменяется.
        if [ -f "$file" ] && ! grep -Fqx -- "$RESOLVER_MARKER" "$file" 2>/dev/null &&
           ! grep -Fqx -- "$file" "$OWNED_FILE.resolvers" 2>/dev/null &&
           ! is_legacy_resolver "$file"; then
            log "warning: существующий $file не принадлежит NeoRoute — не изменяю его" >&2
            continue
        fi
        tmp_resolver="$file.neoroute.$$"
        if printf '%s\n%s\n' "$RESOLVER_MARKER" "$want" > "$tmp_resolver" &&
           chmod 0644 "$tmp_resolver" && mv -f "$tmp_resolver" "$file"; then
            if ! grep -Fqx -- "$file" "$OWNED_FILE.resolvers" 2>/dev/null; then
                echo "$file" >> "$OWNED_FILE.resolvers" || continue
            fi
        else
            rm -f "$tmp_resolver"
            log "warning: не удалось записать $file" >&2
            continue
        fi
        if [ -z "$resolvers" ]; then
            resolvers="\"$file\""
        else
            resolvers="$resolvers, \"$file\""
        fi
    done
    if [ -n "$port" ]; then
        echo "resolvers: $RESOLVER_DIR через локальный split-DNS 127.0.0.1:$port" >&2
    else
        echo "resolvers: создано $(echo $resolvers | wc -w | tr -d ' ') файлов в $RESOLVER_DIR" >&2
    fi
    echo "$resolvers"
}

write_route_policy() {
    # Политика для хелпера: какие адреса сервис динамических маршрутов
    # вправе заводить в туннель и через какой интерфейс. Список исключений
    # always-wins: no-route сервера, адрес туннеля, локальная сеть и
    # адрес VPN-сервера не могут попасть в туннель динамическим правилом.
    local lan="" ip mask bits
    ip=$(ifconfig "$DIRECT_IF" 2>/dev/null | awk '/inet /{print $2; exit}')
    mask=$(ifconfig "$DIRECT_IF" 2>/dev/null | awk '/inet /{print $4; exit}')
    if [ -n "$ip" ] && [ -n "$mask" ]; then
        bits=$(mask_bits "$mask")
        lan="$(net_base "$ip/$bits")/$bits"
    fi
    local server=""
    case "$VPNGATEWAY" in
        *[!0-9.]*|'') server="" ;;
        *) server="$VPNGATEWAY" ;;
    esac
    {
        printf 'utun %s\n' "$TUNDEV"
        printf 'tunnel %s/32\n' "$IP4"
        printf 'server %s\n' "$server"
        printf 'protected %s %s %s\n' "$(list_protected "$MODE")" "$lan" "$IP4/32"
    } > "$SCRIPT_DIR/route-policy.txt"
    log "policy: utun=$TUNDEV server=$server lan=$lan"
}

start_poller() {
    # Фоновый поллер изученных IP (порт dnscache-routes.ps1): раз в 30 с
    # резолвит watch-домены через DNS туннеля и добавляет /32 маршруты.
    local dns first_dns
    dns=$(tunnel_dns_list | awk '{print $1}')
    [ -n "$dns" ] || return 0
    command -v dig >/dev/null 2>&1 || { log "warning: dig не найден, поллер не запущен"; return 0; }
    local owner born generation
    read -r owner < "$SCRIPT_DIR/openconnect.pid" || return 0
    [[ "$owner" =~ ^[1-9][0-9]*$ ]] || return 0
    born=$(LC_ALL=C ps -p "$owner" -o lstart= -o ucomm=) || return 0
    [[ "$born" =~ [[:space:]]openconnect[[:space:]]*$ ]] || return 0
    generation=$(mktemp -d "$SCRIPT_DIR/poll.XXXXXXXX") || return 0
    printf '%s\n' "$generation" > "$POLLER_PID_FILE.generation" || return 0
    (
        active() {
            [[ "$(cat "$POLLER_PID_FILE.generation" 2>/dev/null)" == "$generation" &&
               "$(LC_ALL=C ps -p "$owner" -o lstart= -o ucomm=)" == "$born" ]]
        }
        trap 'rmdir "$generation" 2>/dev/null' EXIT
        while active; do
            for d in $(watch_domains); do
                active || exit 0
                for ip in $(dig +tries=1 +time=2 +short "@$dns" "$d" A 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'); do
                    active || exit 0
                    if ! route -n get "$ip" 2>/dev/null | awk -v dev="$TUNDEV" '$1=="interface:" && $2==dev {ok=1} END{exit !ok}'; then
                        record_route "$ip/32" && printf '%s\n' "$ip" >> "$SCRIPT_DIR/learned-ips.txt"
                    fi
                done
            done
            for ((i=0;i<30;i++)); do active || exit 0; sleep 1; done
        done
    ) > "$POLLER_LOG" 2>&1 &
    echo $! > "$POLLER_PID_FILE"
    log "poller: запущен (pid $(cat "$POLLER_PID_FILE"))"
}

stop_poller() {
    local gen i
    gen=$(cat "$POLLER_PID_FILE.generation" 2>/dev/null) || gen=""
    rm -f "$POLLER_PID_FILE.generation" "$POLLER_PID_FILE"
    case "$gen" in "$SCRIPT_DIR"/poll.????????)
        for ((i=0;i<50;i++)); do [ -d "$gen" ] || return 0; sleep 0.1; done
        log 'poller: stop not confirmed; retaining session journals'; return 1 ;;
    esac
    return 0
}

cleanup_routes() {
    # Exact IPv4 route rows only; a longest-prefix lookup does not prove ownership.
    local keep="${1:-}" tmp table dev cidr extra reply
    [ -f "$OWNED_FILE" ] || return 0
    tmp=$(mktemp "$SCRIPT_DIR/routes.keep.XXXXXXXX") || return 1
    table=$(LC_ALL=C netstat -rn -f inet) || return 1
    while read -r dev cidr extra; do
        if [[ -z "$extra" && "$dev" =~ ^utun[0-9]+$ && "$dev" != "$keep" && "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[12][0-9]|3[012])$ ]] &&
            awk -v want="$cidr" -v dev="$dev" '
                function key(dest,flags,  a,b,n,i,p) {
                    split(dest,a,"/"); n=split(a[1],b,"[.]");
                    if (a[1] !~ /^[0-9.]+$/ || n>4) return "";
                    p=(a[2]!="" ? a[2] : (flags ~ /H/ ? 32 : n*8));
                    for (i=1;i<=4;i++) if (i>n) b[i]=0; else if (b[i]=="" || b[i]>255) return "";
                    return b[1] "." b[2] "." b[3] "." b[4] "/" p;
                }
                $1=="Destination" {for(i=1;i<=NF;i++) if($i=="Netif") col=i; next}
                col && key($1,$3)==want {n++; if($3~/S/ && $col==dev && $2==dev) ok++}
                END {exit !(n==1 && ok==1)}' <<< "$table"; then
            if reply=$(LC_ALL=C route -n delete -net "$cidr" -interface "$dev" 2>&1); then
                case "$reply" in *'not in table'*|*'writing to routing socket'*) ;; *) continue ;; esac
            fi
        fi
        printf '%s\n' "${dev}${cidr:+ $cidr}${extra:+ $extra}" >> "$tmp" || return 1
    done < "$OWNED_FILE"
    mv "$tmp" "$OWNED_FILE"
}

cleanup_owned() {
    local removed=0
    cleanup_routes || return 1
    if [ -f "$OWNED_FILE.resolvers" ]; then
        while read -r f; do
            if [ -n "$f" ] && grep -Fqx -- "$RESOLVER_MARKER" "$f" 2>/dev/null; then
                rm -f "$f" && removed=$((removed + 1))
            elif [ -n "$f" ] &&
                 grep -Eq '^nameserver[[:space:]]+([0-9]{1,3}\.){3}[0-9]{1,3}$' "$f" 2>/dev/null &&
                 ! grep -Eq '^#|^(domain|search|options|port)[[:space:]]' "$f" 2>/dev/null; then
                # В журнале текущей сессии может остаться файл старого формата
                # 1.0.10 (nameserver + необязательный port). Заменяем его
                # новым маркерным только во время connect текущей сессии.
                rm -f "$f" && removed=$((removed + 1))
            fi
        done < "$OWNED_FILE.resolvers"
        rm -f "$OWNED_FILE.resolvers"
    fi
    log "cleanup: removed=$removed"
}

# ---------- Диспетчер reason ----------

case "$REASON" in
    pre-init)
        [ -f "$SESSION_FILE" ] || { log "error: session.json отсутствует"; exit 1; }
        log "---- pre-init ----"
        ;;
    connect|reconnect|attempt-reconnect)
        [ -f "$SESSION_FILE" ] || die "session.json отсутствует"
        [ -n "$TUNDEV" ] || die "TUNDEV не задан"
        [ -n "$IP4" ] || die "INTERNAL_IP4_ADDRESS не задан"
        MODE="$(session_field mode)"
        [ -n "$MODE" ] || MODE="only"
        # Физический интерфейс и шлюз фиксируем ДО любых добавлений маршрутов:
        # после них маршрут к 1.1.1.1 (DNS туннеля) уже уведён в utun.
        DIRECT_IF="$(direct_ifname)"
        DIRECT_GW="$(direct_nexthop)"
        # Never inspect other sessions: their routes may still be active.
        stop_poller || exit 1
        cleanup_routes "$TUNDEV" || die "cannot reconcile session routes"
        log "---- connect ----"
        apply_address
        nets_line="$(build_plan "$MODE")"
        # shellcheck disable=SC2086
        route_add_batch $nets_line
        : apply_resolvers_moved_below
        # маршруты к DNS-серверам туннеля (иначе scoped-запросы утечут)
        dns_routes=""
        for dsrv in $(tunnel_dns_list); do
            dns_routes="$dns_routes $dsrv/32"
        done
        # shellcheck disable=SC2086
        route_add_batch $dns_routes
        resolvers="$(apply_resolvers)"
        # Drop negative answers cached while the scoped DNS routes were down.
        /usr/bin/killall -HUP mDNSResponder 2>/dev/null || log 'warning: DNS cache refresh failed'
        write_route_policy
        start_poller
        protected="$(list_protected "$MODE")"
        log "session: mode=$MODE tun=$TUNDEV desired=$(echo $(session_nets) | wc -w | tr -d ' ') protected=$(echo $protected | wc -w | tr -d ' ')"
        write_context "$(tunnel_ifindex)" "$MODE" "$(tunnel_dns_list | sed 's/ /", "/g' | sed 's/^/"/; s/$/"/')" \
            "$resolvers" "$(learned_ips_json)"
        log "context: written tun=$TUNDEV mode=$MODE"
        ;;
    disconnect)
        log "---- disconnect ----"
        stop_poller || exit 1
        cleanup_owned
        rm -f "$CONTEXT_FILE"
        ;;
    *)
        log "warning: неизвестный reason=$REASON — ничего не делаем"
        ;;
esac

exit 0
