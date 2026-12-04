#include "rockblack.h"

#include "catalog_store.h"

#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRegularExpression>
#include <QSet>
#include <QTimer>
#include <QUrl>

namespace
{

const char* kRepo = "RockBlack-VPN/ip-address";

QByteArray fetch(const QString& url, int timeoutMs, QString* error)
{
    QNetworkAccessManager manager;
    QNetworkRequest request{QUrl(url)};
    request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("NeoRoute-VPN/2.0"));
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);

    QNetworkReply* reply = manager.get(request);
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    timer.start(timeoutMs);
    loop.exec();

    QByteArray data;
    if (!reply->isFinished()) {
        reply->abort();
        if (error != nullptr) {
            *error = QStringLiteral("таймаут: %1").arg(url);
        }
    } else if (reply->error() != QNetworkReply::NoError) {
        if (error != nullptr) {
            *error = reply->errorString();
        }
    } else {
        data = reply->readAll();
    }
    reply->deleteLater();
    return data;
}

int mask_to_prefix(const QString& mask)
{
    const QStringList parts = mask.split(QLatin1Char('.'));
    if (parts.size() != 4) {
        return -1;
    }
    int bits = 0;
    for (const QString& part : parts) {
        bool ok = false;
        const int value = part.toInt(&ok);
        if (!ok || value < 0 || value > 255) {
            return -1;
        }
        bits += 8;
        int check = value;
        for (int i = 0; i < 8; i++) {
            if ((check & 0x80) == 0) {
                bits--;
            }
            check = (check << 1) & 0xFF;
        }
    }
    return bits;
}

void parse_route_batch(const QString& text, QSet<QString>* cidrs)
{
    static const QRegularExpression rx(
        QStringLiteral("route\\s+add\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+mask\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)"),
        QRegularExpression::CaseInsensitiveOption);
    auto it = rx.globalMatch(text);
    while (it.hasNext()) {
        const QRegularExpressionMatch match = it.next();
        const QString network = match.captured(1);
        const int prefix = mask_to_prefix(match.captured(2));
        /* Сети /12 и шире не берём: программа сама отвергает такие правила
         * (они затягивают в туннель миллионы чужих адресов), и каталог не
         * должен предлагать то, что потом нельзя применить. */
        if (prefix >= 13 && prefix <= 32) {
            cidrs->insert(QStringLiteral("%1/%2").arg(network).arg(prefix));
        }
    }
}

void parse_domains(const QString& text, QSet<QString>* domains)
{
    for (QString line : text.split(QLatin1Char('\n'))) {
        line = line.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) {
            continue;
        }
        const int comment = line.indexOf(QLatin1Char('#'));
        if (comment > 0) {
            line = line.left(comment).trimmed();
        }
        if (line.size() < 4 || !line.contains(QLatin1Char('.'))) {
            continue;
        }
        if (line.count(QLatin1Char('.')) >= 3 && line.at(0).isDigit()) {
            continue; /* IP, not a domain */
        }
        domains->insert(line.toLower());
    }
}

QString service_name(const QString& path, bool global)
{
    if (global) {
        const QStringList parts = path.split(QLatin1Char('/'));
        if (parts.size() >= 2) {
            return parts.at(1);
        }
    }
    QString base = path.section(QLatin1Char('/'), -1);
    base.remove(QStringLiteral(".bat"));
    const int underscore = base.indexOf(QStringLiteral("_domain"));
    if (underscore > 0) {
        base = base.left(underscore);
    }
    return base;
}

} // namespace

namespace RockBlack
{

int update(QString* error)
{
    const QString treeUrl = QStringLiteral("https://api.github.com/repos/%1/git/trees/main?recursive=1")
                                .arg(QString::fromLatin1(kRepo));
    const QByteArray treeData = fetch(treeUrl, 30000, error);
    if (treeData.isEmpty()) {
        return -1;
    }

    const QJsonDocument treeDoc = QJsonDocument::fromJson(treeData);
    const QJsonArray tree = treeDoc.object().value(QStringLiteral("tree")).toArray();
    if (tree.isEmpty()) {
        if (error != nullptr) {
            *error = QStringLiteral("не удалось получить список файлов");
        }
        return -1;
    }

    QHash<QString, QSet<QString>> cidrs;
    QHash<QString, QSet<QString>> domains;
    QHash<QString, QString> categories;

    int processed = 0;
    const int kMaxFiles = 300;

    for (const QJsonValue& value : tree) {
        if (processed >= kMaxFiles) {
            break;
        }
        const QString path = value.toObject().value(QStringLiteral("path")).toString();
        if (!path.endsWith(QStringLiteral(".bat")) && path.indexOf(QStringLiteral("_domain")) < 0) {
            continue;
        }
        const bool global = path.startsWith(QStringLiteral("Global/"));
        if (!global && !path.startsWith(QStringLiteral("RU-RU/"))) {
            continue;
        }

        const QString rawUrl = QStringLiteral("https://raw.githubusercontent.com/%1/main/%2")
                                   .arg(QString::fromLatin1(kRepo), path);
        QString fetchError;
        const QByteArray data = fetch(rawUrl, 15000, &fetchError);
        if (data.isEmpty()) {
            continue;
        }
        processed++;

        const QString name = service_name(path, global);
        if (name.isEmpty()) {
            continue;
        }
        categories[name] = global ? QStringLiteral("RockBlack · Global") : QStringLiteral("RockBlack · RU");

        const QString text = QString::fromUtf8(data);
        if (path.endsWith(QStringLiteral(".bat"))) {
            parse_route_batch(text, &cidrs[name]);
        } else {
            parse_domains(text, &domains[name]);
        }
    }

    if (cidrs.isEmpty() && domains.isEmpty()) {
        if (error != nullptr) {
            *error = QStringLiteral("в репозитории не найдено данных");
        }
        return -1;
    }

    QSet<QString> names;
    for (auto it = cidrs.constBegin(); it != cidrs.constEnd(); ++it) {
        names.insert(it.key());
    }
    for (auto it = domains.constBegin(); it != domains.constEnd(); ++it) {
        names.insert(it.key());
    }

    QJsonArray services;
    for (const QString& name : names) {
        QJsonObject service;
        service.insert(QStringLiteral("id"), QStringLiteral("rb:") + name.toLower());
        service.insert(QStringLiteral("name"), name);
        service.insert(QStringLiteral("category"), categories.value(name, QStringLiteral("RockBlack")));
        service.insert(QStringLiteral("color"), QStringLiteral("#4b5563"));
        service.insert(QStringLiteral("source"), QStringLiteral("rockblack"));

        QJsonArray domainArray;
        for (const QString& domain : domains.value(name)) {
            domainArray.append(domain);
        }
        service.insert(QStringLiteral("domains"), domainArray);

        QJsonArray cidrArray;
        for (const QString& cidr : cidrs.value(name)) {
            cidrArray.append(cidr);
        }
        service.insert(QStringLiteral("cidrs"), cidrArray);

        services.append(service);
    }

    QJsonObject root;
    root.insert(QStringLiteral("version"), 1);
    root.insert(QStringLiteral("services"), services);

    QFile out(CatalogStore::data_dir() + QStringLiteral("/rockblack.json"));
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error != nullptr) {
            *error = QStringLiteral("не удалось записать файл каталога");
        }
        return -1;
    }
    out.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
    out.close();

    return services.size();
}

} // namespace RockBlack
