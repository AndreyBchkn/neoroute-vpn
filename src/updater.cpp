#include "updater.h"

#include "config.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QRegularExpression>

namespace {

const char* kApiUrl = "https://api.github.com/repos/AndreyBchkn/neoroute-vpn/releases?per_page=30";

/* Разбор версии из тега: "v2.1.0" -> "2.1.0", "v1.0.5-macos" -> "1.0.5". */
QString versionFromTag(const QString& tag)
{
    static const QRegularExpression re(QStringLiteral("^v?(\\d+(?:\\.\\d+){0,2})"));
    const auto m = re.match(tag.trimmed());
    return m.hasMatch() ? m.captured(1) : QString();
}

bool isMac() {
#ifdef Q_OS_MACOS
    return true;
#else
    return false;
#endif
}

/* Подходит ли релиз этой платформе: по имени файла-вложения. */
bool releaseFits(QJsonObject const& release, const QString& assetSuffix, QUrl* fileUrl)
{
    const QJsonArray assets = release.value(QStringLiteral("assets")).toArray();
    for (const QJsonValue& a : assets) {
        const QJsonObject asset = a.toObject();
        const QString name = asset.value(QStringLiteral("name")).toString();
        if (name.endsWith(assetSuffix, Qt::CaseInsensitive)) {
            if (fileUrl)
                *fileUrl = QUrl(asset.value(QStringLiteral("browser_download_url")).toString());
            return true;
        }
    }
    return false;
}

} // namespace

int compareVersions(const QString& a, const QString& b)
{
    const QStringList pa = a.split(QLatin1Char('.'));
    const QStringList pb = b.split(QLatin1Char('.'));
    const int n = qMax(pa.size(), pb.size());
    for (int i = 0; i < n; ++i) {
        const int va = i < pa.size() ? pa.at(i).toInt() : 0;
        const int vb = i < pb.size() ? pb.at(i).toInt() : 0;
        if (va != vb)
            return va < vb ? -1 : 1;
    }
    return 0;
}

Updater::Updater(QObject* parent)
    : QObject(parent)
    , m_net(new QNetworkAccessManager(this))
{
}

void Updater::check()
{
    if (m_reply)
        return;
    QNetworkRequest request{QUrl(QString::fromLatin1(kApiUrl))};
    request.setHeader(QNetworkRequest::UserAgentHeader,
                      QStringLiteral("NeoRouteVPN/%1").arg(QStringLiteral(PROJECT_VERSION)));
    request.setRawHeader("Accept", "application/vnd.github+json");
    request.setTransferTimeout(15000);
    m_reply = m_net->get(request);
    connect(m_reply, &QNetworkReply::finished, this, &Updater::onFinished);
}

void Updater::onFinished()
{
    QNetworkReply* reply = m_reply;
    m_reply = nullptr;
    reply->deleteLater();

    QString error;
    if (reply->error() != QNetworkReply::NoError)
        error = reply->errorString();

    const QByteArray body = reply->readAll();
    const QJsonDocument doc = QJsonDocument::fromJson(body);
    if (!doc.isArray()) {
        if (error.isEmpty())
            error = QStringLiteral("unexpected response");
        emit checked(false, QString(), QUrl(), QUrl(), error);
        return;
    }

    const QString suffix = isMac() ? QStringLiteral(".dmg") : QStringLiteral(".exe");
    for (const QJsonValue& value : doc.array()) {
        const QJsonObject release = value.toObject();
        if (release.value(QStringLiteral("draft")).toBool())
            continue;
        QUrl fileUrl;
        if (!releaseFits(release, suffix, &fileUrl))
            continue;
        const QString tag = release.value(QStringLiteral("tag_name")).toString();
        const QString version = versionFromTag(tag);
        if (version.isEmpty())
            continue;
        const bool newer = compareVersions(version, QStringLiteral(PROJECT_VERSION)) > 0;
        emit checked(newer, version,
                     QUrl(release.value(QStringLiteral("html_url")).toString()),
                     fileUrl, QString());
        return;
    }
    emit checked(false, QString(), QUrl(), QUrl(), QString());
}

void Updater::installUpdate(const QUrl& fileUrl)
{
    if (m_download || !fileUrl.isValid()) {
        emit installFailed(QStringLiteral("invalid download url"));
        return;
    }
    m_installerUrl = fileUrl;
    QNetworkRequest request{fileUrl};
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setHeader(QNetworkRequest::UserAgentHeader,
                      QStringLiteral("NeoRouteVPN/%1").arg(QStringLiteral(PROJECT_VERSION)));
    request.setTransferTimeout(180000);
    m_download = m_net->get(request);
    connect(m_download, &QNetworkReply::downloadProgress, this,
            [this](qint64 received, qint64 total) { emit downloadProgress(received, total); });
    connect(m_download, &QNetworkReply::finished, this, &Updater::onDownloadFinished);
}

void Updater::onDownloadFinished()
{
    QNetworkReply* reply = m_download;
    m_download = nullptr;
    reply->deleteLater();

    if (reply->error() != QNetworkReply::NoError) {
        emit installFailed(reply->errorString());
        return;
    }

    const QString suffix = isMac() ? QStringLiteral(".dmg") : QStringLiteral(".exe");
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::TempLocation)
        + QStringLiteral("/neoroute-update");
    QDir().mkpath(dir);
    const QString installerPath = dir + QStringLiteral("/setup") + suffix;
    QFile out(installerPath);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        emit installFailed(out.errorString());
        return;
    }
    out.write(reply->readAll());
    out.close();

    QString script;
    QString error;
    if (!writeInstallScript(installerPath, &script, &error)) {
        emit installFailed(error);
        return;
    }

    /* Запускаем сценарий отдельно от программы: она сейчас закроется, а
     * сценарий должен пережить её и поставить новую версию. */
#ifdef Q_OS_WIN
    const QString runner = QStringLiteral("wscript.exe");
    const QStringList runnerArgs{ QDir::toNativeSeparators(script) };
#else
    const QString runner = QStringLiteral("/usr/bin/osascript");
    const QStringList runnerArgs{ QStringLiteral("-e"),
        QStringLiteral("do shell script \"/bin/bash %1\" with administrator privileges").arg(script) };
#endif
    const bool started = QProcess::startDetached(runner, runnerArgs);
    if (!started) {
        emit installFailed(QStringLiteral("could not start installer script"));
        return;
    }
    emit installStarted();
}

bool Updater::writeInstallScript(const QString& installerPath, QString* scriptPath, QString* error)
{
    Q_UNUSED(scriptPath);
#ifdef Q_OS_WIN
    /* Windows: ждём закрытия программы, ставим молча, запускаем снова.
     * Запуск идёт через VBS-обёртку со скрытым окном — консоль не появляется
     * и ничего не остаётся висеть после установки. */
    const QString appExe = QCoreApplication::applicationFilePath();
    const QString dir = QFileInfo(installerPath).absolutePath();
    const QString bat = dir + QStringLiteral("/install.cmd");
    const QString vbs = dir + QStringLiteral("/install.vbs");
    QFile f(bat);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        *error = f.errorString();
        return false;
    }
    QTextStream ts(&f);
    ts << "@echo off\r\n"
       << "timeout /t 2 /nobreak >nul\r\n"
       << "taskkill /IM NeoRouteVPN.exe /F >nul 2>&1\r\n"
       << "timeout /t 1 /nobreak >nul\r\n"
       << "\"" << QDir::toNativeSeparators(installerPath) << "\" /S\r\n"
       << "start \"\" \"" << QDir::toNativeSeparators(appExe) << "\"\r\n";
    f.close();

    QFile v(vbs);
    if (!v.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        *error = v.errorString();
        return false;
    }
    const QString nativeBat = QDir::toNativeSeparators(bat);
    const QString nativeInstaller = QDir::toNativeSeparators(installerPath);
    QTextStream vs(&v);
    vs << QStringLiteral(
              "Set sh = CreateObject(\"WScript.Shell\")\n"
              "sh.Run \"cmd /c \"\"%1\"\"\", 0, True\n"
              "Set fso = CreateObject(\"Scripting.FileSystemObject\")\n"
              "On Error Resume Next\n"
              "fso.DeleteFile \"%2\", True\n"
              "fso.DeleteFile \"%1\", True\n"
              "fso.DeleteFile WScript.ScriptFullName, True\n")
              .arg(nativeBat, nativeInstaller);
    v.close();
    *scriptPath = vbs;
    return true;
#else
    /* macOS: монтируем DMG, заменяем приложение, ставим хелпер, запускаем.
     * Всё под администратором — система один раз спросит пароль. */
    const QString sh = QFileInfo(installerPath).absolutePath() + QStringLiteral("/install.sh");
    const QString dmgEsc = installerPath;
    QFile f(sh);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        *error = f.errorString();
        return false;
    }
    QTextStream ts(&f);
    ts << "#!/bin/bash\n"
       << "sleep 4\n"
       << "MNT=$(/usr/bin/hdiutil attach -nobrowse -readonly \"" << dmgEsc << "\" | /usr/bin/tail -1 | /usr/bin/awk '{print $3}')\n"
       << "/usr/bin/killall -TERM 'NeoRoute VPN' 2>/dev/null || true\n"
       << "sleep 2\n"
       << "/bin/rm -rf '/Applications/NeoRoute VPN.app'\n"
       << "/usr/bin/ditto \"$MNT/NeoRoute VPN.app\" '/Applications/NeoRoute VPN.app'\n"
       << "if [ -f \"$MNT/NeoRoute Helper.pkg\" ]; then /usr/sbin/installer -pkg \"$MNT/NeoRoute Helper.pkg\" -target / ; fi\n"
       << "/usr/bin/xattr -cr '/Applications/NeoRoute VPN.app' 2>/dev/null || true\n"
       << "/usr/sbin/chown -R root:wheel '/Applications/NeoRoute VPN.app'\n"
       << "/usr/bin/hdiutil detach \"$MNT\" >/dev/null 2>&1 || true\n"
       << "/usr/bin/open -a '/Applications/NeoRoute VPN.app'\n"
       << "/bin/rm -f \"" << dmgEsc << "\" \"$0\"\n";
    f.close();
    QFile::setPermissions(sh, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    *scriptPath = sh;
    return true;
#endif
}

