#include "cisco_discovery.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSet>
#include <QStringList>
#include <QUrl>
#include <QXmlStreamReader>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

namespace
{

QString sanitize_gateway(const QString& raw)
{
    QString value = raw.trimmed();
    if (value.isEmpty()) {
        return {};
    }
    if (value.contains(QStringLiteral("://"))) {
        const QUrl url(value, QUrl::StrictMode);
        if (!url.isValid() || !url.userInfo().isEmpty()) {
            return {};
        }
        value = url.host();
    }
    const int slash = value.indexOf(QLatin1Char('/'));
    if (slash >= 0) {
        value = value.left(slash);
    }
    if (value.contains(QLatin1Char('@')) || value.contains(QLatin1Char(' '))) {
        return {};
    }
    // Допускаем только буквы, цифры, точку, дефис и порт — без путей и параметров.
    for (const QChar ch : value) {
        if (!ch.isLetterOrNumber() && ch != QLatin1Char('.') && ch != QLatin1Char('-')
            && ch != QLatin1Char(':')) {
            return {};
        }
    }
    if (!value.contains(QLatin1Char('.')) || value.size() > 253) {
        return {};
    }
    return value;
}

QString read_host(const QString& path, bool* readable)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (readable != nullptr) {
            *readable = false;
        }
        return {};
    }
    if (file.size() > 1024 * 1024) {
        file.close();
        if (readable != nullptr) {
            *readable = false;
        }
        return {};
    }
    const QByteArray data = file.readAll();
    file.close();
    if (readable != nullptr) {
        *readable = true;
    }

    QXmlStreamReader xml(data);
    QString hostName;
    QString hostAddress;
    while (!xml.atEnd()) {
        if (xml.readNext() != QXmlStreamReader::StartElement) {
            continue;
        }
        if (xml.name() == QLatin1String("HostName") && hostName.isEmpty()) {
            hostName = xml.readElementText(QXmlStreamReader::SkipChildElements);
        } else if (xml.name() == QLatin1String("HostAddress") && hostAddress.isEmpty()) {
            hostAddress = xml.readElementText(QXmlStreamReader::SkipChildElements);
        }
    }
    if (xml.hasError()) {
        return {};
    }
    const QString candidate = !hostName.isEmpty() ? hostName : hostAddress;
    return sanitize_gateway(candidate);
}

QStringList profile_directories()
{
    QStringList dirs;
    const QString programData = qEnvironmentVariable("ProgramData");
    if (!programData.isEmpty()) {
        dirs << programData + QStringLiteral("/Cisco/Cisco Secure Client/Profile");
        dirs << programData + QStringLiteral("/Cisco/Cisco AnyConnect Secure Mobility Client/Profile");
        dirs << programData + QStringLiteral("/Cisco/Cisco AnyConnect Secure Connection/Profile");
    }
    return dirs;
}

} // namespace

namespace CiscoDiscovery
{

Result discover()
{
    Result result;
#ifdef Q_OS_WIN
    result.supported = true;

    DWORD sessionId = 0;
    if (ProcessIdToSessionId(GetCurrentProcessId(), &sessionId) && sessionId != 0) {
        result.sameUserContext = sessionId == WTSGetActiveConsoleSessionId();
    }

    QSet<QString> seen;
    for (const QString& dirPath : profile_directories()) {
        QDir dir(dirPath);
        if (!dir.exists()) {
            continue;
        }
        const QFileInfoList files = dir.entryInfoList(QStringList() << QStringLiteral("*.xml"),
                                                      QDir::Files, QDir::Name);
        int processed = 0;
        for (const QFileInfo& info : files) {
            if (++processed > 100) {
                break;
            }
            bool readable = false;
            const QString gateway = read_host(info.absoluteFilePath(), &readable);
            if (!readable) {
                result.hadUnreadableProfiles = true;
                continue;
            }
            if (gateway.isEmpty() || seen.contains(gateway.toLower())) {
                continue;
            }
            seen.insert(gateway.toLower());
            Profile profile;
            profile.name = info.completeBaseName();
            profile.gateway = gateway;
            result.profiles << profile;
        }
    }
#endif
    return result;
}

} // namespace CiscoDiscovery
