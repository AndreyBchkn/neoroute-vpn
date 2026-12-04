#pragma once

#include <QObject>
#include <QSettings>

// This class is a thin wrapper over QSettings that ensures we retain
// compatibility with the existing settings even if we change the
// application name or the company name.
//
// Modify it when settings should become intentionally incompatible.
class OcSettings : public QSettings {
public:
#ifdef Q_OS_MACOS
    /* macOS: нативный plist-бэкенд делит ключи по точкам, а имена профилей
     * содержат домены с точками (server:vpn.example.com). INI-формат хранит
     * пути по '/' — имена профилей остаются целыми. */
    OcSettings() : QSettings(QSettings::IniFormat, QSettings::UserScope,
        QStringLiteral("NeoRoute"), QStringLiteral("NeoRoute VPN")) { }
#else
    OcSettings() : QSettings(QStringLiteral("NeoRoute"), QStringLiteral("NeoRoute VPN")) { }
#endif
};

