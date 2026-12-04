#include "updater.h"

#include "config.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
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
