# NeoRoute VPN

Клиент VPN с раздельной маршрутизацией для Windows и macOS. Форк
[openconnect-gui](https://github.com/openconnect/openconnect-gui) на базе
библиотеки [OpenConnect](https://www.infradead.org/openconnect/).

## Чем отличается от исходного клиента

- **Раздельная маршрутизация по доменам и подсетям.** Три режима: весь трафик
  в туннеле, только выбранные ресурсы, всё кроме выбранных.
- **Каталог сервисов** с готовыми наборами доменов и сетей, плюс загрузка
  внешних списков правил (`.lst`/`.txt`).
- **Локальный DNS-резолвер** для доменов профиля: адрес сайта попадает в систему
  только после того, как маршрут до него уже установлен.
- **Многоязычный интерфейс** (русский, английский и другие) на основе
  редактируемых файлов переводов `.ts`.
- Установщик Windows и DMG для macOS, автозапуск, профили в файлах.

## Сборка

### Windows (MinGW/MSYS2, Qt 6)

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Нужны: Qt 6 (Core, Gui, Widgets, Network, StateMachine), OpenConnect
(`libopenconnect`), OpenSSL, GnuTLS, Wintun.

### macOS (Qt 6)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Переводы

Исходники переводов лежат в `src/translations/*.ts`, собираются в `.qm`
командой `lrelease`. Файл можно править вручную текстовым редактором.

## Лицензия

GNU General Public License v2.0 — см. [LICENSE.txt](LICENSE.txt).
Проект является производной работой openconnect-gui (GPL-2.0);
исходные копирайты сохранены, см. [AUTHORS](AUTHORS) и историю в
[CHANGELOG.md](CHANGELOG.md).
