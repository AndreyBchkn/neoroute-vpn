#!/bin/bash
# Хелпер: предзагрузка исходников формул Homebrew через зеркала Tsinghua/GitHub,
# когда исходный хост недоступен (gmplib.org и т. п.).
# Использование: ./brew-fill.sh gmp nettle ...
BREW=/usr/local/bin/brew
MIRROR_GNU=https://mirrors.tuna.tsinghua.edu.cn/gnu
MIRROR_NETTLE=https://mirrors.tuna.tsinghua.edu.cn/gnu/nettle
for f in "$@"; do
    CACHE=$("$BREW" --cache --build-from-source "$f" 2>/dev/null)
    NAME=$(basename "$CACHE" | sed 's/^[0-9a-f]*--//')
    VERSION=$(echo "$NAME" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+([a-z]?[0-9]*)?')
    URLS=()
    case "$f" in
        gmp)       URLS+=("$MIRROR_GNU/gmp/$NAME") ;;
        nettle)    URLS+=("$MIRROR_NETTLE/$NAME") ;;
        libtasn1|libunistring|libidn2|libpsl) URLS+=("$MIRROR_GNU/$f/$NAME") ;;
        *)         URLS+=("") ;;
    esac
    if [ -f "$CACHE" ]; then
        echo "$f: уже в кэше"
        continue
    fi
    ok=0
    for u in "${URLS[@]}"; do
        [ -n "$u" ] || continue
        echo "$f: пробуем $u"
        if curl -fsSL --max-time 120 -o "$CACHE" "$u"; then
            ok=1; break
        fi
        rm -f "$CACHE"
    done
    [ $ok -eq 1 ] && echo "$f: ЗАГРУЖЕНО в кэш" || echo "$f: НЕ удалось ($NAME)"
done
