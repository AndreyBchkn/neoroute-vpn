#!/bin/bash
# Установка привилегированного хелпера NeoRoute на macOS (нужен sudo).
# Выполняется один раз; повторный запуск обновляет бинарник и конфиг.
set -eu

HELPER_SRC="${1:?путь к бинарнику хелпера}"
APP_RES_DIR="${2:-/Applications/NeoRoute VPN.app/Contents/Resources}"

echo 1 | sudo -S true 2>/dev/null || true

sudo mkdir -p /Library/PrivilegedHelperTools "/Library/Application Support/NeoRoute"
sudo cp "$HELPER_SRC" "/Library/PrivilegedHelperTools/ru.topstudia.neoroute.helper"
sudo chown root:wheel "/Library/PrivilegedHelperTools/ru.topstudia.neoroute.helper"
sudo chmod 755 "/Library/PrivilegedHelperTools/ru.topstudia.neoroute.helper"

# Доверенные префиксы скриптов: бандл в /Applications + каталог разработки.
{
    echo "# доверенные префиксы путей к скриптам (по одному в строке)"
    echo "/Applications/NeoRoute VPN.app/Contents/Resources/"
    echo "$APP_RES_DIR"
} | sudo tee "/Library/Application Support/NeoRoute/helper.conf" > /dev/null

# launchd: socket activation от root
sudo tee /Library/LaunchDaemons/ru.topstudia.neoroute.helper.plist > /dev/null << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>ru.topstudia.neoroute.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/PrivilegedHelperTools/ru.topstudia.neoroute.helper</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
PLIST

sudo launchctl bootout system/ru.topstudia.neoroute.helper 2>/dev/null || true
sudo launchctl bootstrap system /Library/LaunchDaemons/ru.topstudia.neoroute.helper

# Проверка: подключение к сокету, ожидаем PONG
sleep 1
RESP=$(printf 'PING\n' | nc -U /var/run/neoroute-helper.sock 2>/dev/null | head -1)
if [ "$RESP" = "PONG 1.0" ]; then
    echo "HELPER_OK: $RESP"
else
    echo "HELPER_FAIL: ответ='$RESP'"
    exit 1
fi
