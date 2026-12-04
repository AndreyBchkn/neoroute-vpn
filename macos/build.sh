#!/bin/bash
# Сборка NeoRoute VPN для macOS — одна команда на чистой машине.
# Требования: macOS 12+, установленные Command Line Tools (xcode-select --install).
# Что делает: ставит зависимости через Homebrew, конфигурирует CMake,
# собирает приложение в build/NeoRoute VPN.app и прогоняет --self-test.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "== 1/4 Homebrew и зависимости =="
if ! command -v brew >/dev/null 2>&1; then
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi
brew list --formula >/dev/null 2>&1 || true
for pkg in cmake ninja qt@6 openconnect pkg-config; do
    brew list --formula "$pkg" >/dev/null 2>&1 || brew install "$pkg"
done
QT_PREFIX=$(brew --prefix qt@6)

echo "== 2/4 Конфигурация CMake =="
cmake -S . -B build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$QT_PREFIX" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=12.0 \
    -DNEOROUTE_MACOS_BUNDLE=ON

echo "== 3/4 Сборка =="
cmake --build build -j "$(sysctl -n hw.ncpu)"

echo "== 4/4 Самопроверка =="
./build/bin/NeoRouteVPN.app/Contents/MacOS/NeoRouteVPN --self-test

echo
echo "Готово: build/bin/NeoRoute VPN.app"
echo "Дальше: подключение — открыть приложение и нажать «Подключить»"
echo "(профиль переносится из Windows-профиля; секреты запросятся заново)."
