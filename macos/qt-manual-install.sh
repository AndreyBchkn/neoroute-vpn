#!/bin/bash
# Ручная установка Qt 6.5.3 (clang_64) из зеркала Tsinghua — без aqt.
set -u
BASE="https://mirrors.tuna.tsinghua.edu.cn/qt/online/qtsdkrepository/mac_x64/desktop/qt6_653"
DEST="/Users/andrejbicukin/Qt"
TMP="/tmp/qt653-dl"
mkdir -p "$TMP" "$DEST"
cd "$TMP"

FILES=(
    "qt.qt6.653.clang_64/6.5.3-0-202309260341meta.7z"
    "qt.qt6.653.clang_64/6.5.3-0-202309260341qtbase-MacOS-MacOS_12-Clang-MacOS-MacOS_12-X86_64-ARM64.7z"
    "qt.qt6.653.clang_64/6.5.3-0-202309260341qtdeclarative-MacOS-MacOS_12-Clang-MacOS-MacOS_12-X86_64-ARM64.7z"
    "qt.qt6.653.clang_64/6.5.3-0-202309260341qtsvg-MacOS-MacOS_12-Clang-MacOS-MacOS_12-X86_64-ARM64.7z"
    "qt.qt6.653.clang_64/6.5.3-0-202309260341qttools-MacOS-MacOS_12-Clang-MacOS-MacOS_12-X86_64-ARM64.7z"
    "qt.qt6.653.clang_64/6.5.3-0-202309260341qttranslations-MacOS-MacOS_12-Clang-MacOS-MacOS_12-X86_64-ARM64.7z"
    "qt.qt6.653.addons.qtscxml.clang_64/6.5.3-0-202309260341qtscxml-MacOS-MacOS_12-Clang-MacOS-MacOS_12-X86_64-ARM64.7z"
)

for rel in "${FILES[@]}"; do
    name="$(basename "$rel")"
    dir="$(dirname "$rel")"
    if [ ! -f "$name" ]; then
        echo "качаем $name"
        curl -fsSL --retry 3 --max-time 600 "$BASE/$dir/$name" -o "$name" || { echo "ОШИБКА: $name"; exit 1; }
    fi
    curl -fsSL --max-time 30 "$BASE/$dir/$name.sha256" -o "$name.sha256" 2>/dev/null
    if [ -f "$name.sha256" ]; then
        want=$(awk '{print $1}' "$name.sha256")
        have=$(shasum -a 256 "$name" | awk '{print $1}')
        if [ "$want" != "$have" ]; then
            echo "SHA256 НЕСОВПАЛ: $name"
            exit 1
        fi
        echo "sha256 ok: $name"
    else
        echo "нет .sha256 (пропускаю проверку): $name"
    fi
done

echo "=== распаковка ==="
python3 -m pip install --user -q py7zr 2>/dev/null || pip3 install --user -q py7zr
for rel in "${FILES[@]}"; do
    name="$(basename "$rel")"
    echo "распаковка $name"
    python3 -m py7zr x -y -o"$DEST" "$name" || { echo "ОШИБКА распаковки $name"; exit 1; }
done

echo "=== итог ==="
ls "$DEST/6.5.3/macos/bin/qmake" 2>/dev/null && echo "QT_READY" || { echo "layout:"; find "$DEST" -maxdepth 3 -type d | head -8; }
