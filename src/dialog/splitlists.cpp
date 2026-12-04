#include "splitlists.h"
#include "list_sources.h"
#include "splitrules.h"

#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QTimer>

namespace SplitLists
{
namespace
{
constexpr qsizetype maxBytes = 40 * 1024 * 1024;
constexpr qsizetype maxEntries = 300000;

bool parse_list(const QString& text, QStringList* nets, QStringList* domains,
                const std::function<bool()>& canceled)
{
    QSet<QString> seenNets;
    QSet<QString> seenDomains;
    if (nets) {
        seenNets = QSet<QString>(nets->cbegin(), nets->cend());
    }
    if (domains) {
        seenDomains = QSet<QString>(domains->cbegin(), domains->cend());
    }
    const auto add = [](const QString& entry, QSet<QString>& seen, QStringList* out) {
        if (out != nullptr && !entry.isEmpty() && !seen.contains(entry)) {
            seen.insert(entry);
            out->append(entry);
        }
    };
    // Scan one line at a time: do not allocate a second list of every line in a large response.
    for (qsizetype start = 0, end = 0; start < text.size(); start = end + 1) {
        if (canceled && canceled()) {
            return false;
        }
        end = text.indexOf(QLatin1Char('\n'), start);
        if (end < 0) {
            end = text.size();
        }
        QString line = text.mid(start, end - start).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')) || line.startsWith(QStringLiteral("//"))) {
            continue;
        }
        const qsizetype comment = line.indexOf(QLatin1Char('#'));
        if (comment >= 0) {
            line = line.left(comment).trimmed();
        }
        if (line.startsWith(QStringLiteral("full:"))) {
            line = line.mid(5);
        } else if (line.startsWith(QStringLiteral("domain:"))) {
            const QString bare = SplitRules::canonical_domain(line.mid(7));
            add(bare, seenDomains, domains);
            if (!bare.isEmpty() && !bare.startsWith(QLatin1Char('*'))) {
                add(QStringLiteral("*.") + bare, seenDomains, domains);
            }
            continue;
        } else if (line.startsWith(QStringLiteral("regexp:")) || line.startsWith(QStringLiteral("keyword:"))) {
            continue;
        }
        const QString network = SplitRules::canonical_network(line, true);
        if (!network.isEmpty()) {
            add(network, seenNets, nets);
        } else {
            add(SplitRules::canonical_domain(line), seenDomains, domains);
        }
    }
    return true;
}
}

QString lists_dir()
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + QStringLiteral("/lists");
    QDir().mkpath(dir);
    return dir;
}

QString path_for(const QString& url)
{
    const QString name = QString::fromLatin1(
        QCryptographicHash::hash(url.toUtf8(), QCryptographicHash::Md5).toHex()) + QStringLiteral(".lst");
    return lists_dir() + QLatin1Char('/') + name;
}

QStringList stored_files()
{
    const QDir dir(lists_dir());
    QStringList out;
    for (const QFileInfo& fi : dir.entryInfoList(QStringList() << QStringLiteral("*.lst"), QDir::Files)) {
        out << fi.absoluteFilePath();
    }
    return out;
}

void remove_all()
{
    for (const QString& path : stored_files()) {
        QFile::remove(path);
    }
}

void parse_text(const QString& text, QStringList* nets, QStringList* domains)
{
    parse_list(text, nets, domains, {});
}

int download(const QString& url, QString* err, const std::function<bool()>& canceled,
             SplitRules::FilterStats* stats)
{
    const auto fail = [err](const QString& message) {
        if (err) {
            *err = message;
        }
        return -1;
    };
    const QString normalized = ListSources::canonical_download_url(url);
    if (normalized.isEmpty()) {
        return fail(QStringLiteral("Нужна корректная ссылка HTTP или HTTPS."));
    }
    if (canceled && canceled()) {
        return fail(QStringLiteral("Загрузка отменена."));
    }

    QNetworkAccessManager manager;
    QNetworkRequest request{QUrl(normalized)};
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("NeoRoute-VPN"));

    QNetworkReply* reply = manager.get(request);
    reply->setReadBufferSize(64 * 1024);
    QByteArray data;
    bool tooLarge = false;
    bool timedOut = false;
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QTimer cancelPoll;
    const auto collect = [&] {
        data += reply->readAll();
        if (data.size() > maxBytes) {
            tooLarge = true;
            reply->abort();
        }
    };
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, collect);
    QObject::connect(reply, &QNetworkReply::metaDataChanged, &loop, [&] {
        if (reply->header(QNetworkRequest::ContentLengthHeader).toLongLong() > maxBytes) {
            tooLarge = true;
            reply->abort();
        }
    });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timeout, &QTimer::timeout, &loop, [&] {
        timedOut = true;
        reply->abort();
        loop.quit();
    });
    QObject::connect(&cancelPoll, &QTimer::timeout, &loop, [&] {
        if (canceled && canceled()) {
            reply->abort();
            loop.quit();
        }
    });
    timeout.start(60000);
    if (canceled) {
        cancelPoll.start(100);
    }
    if (!reply->isFinished()) {
        loop.exec();
    }
    if (canceled && canceled()) {
        return fail(QStringLiteral("Загрузка отменена."));
    }
    if (timedOut) {
        return fail(QStringLiteral("Таймаут загрузки."));
    }
    if (tooLarge) {
        return fail(QStringLiteral("Файл списка больше 40 МБ."));
    }
    if (reply->error() != QNetworkReply::NoError) {
        return fail(reply->errorString());
    }
    collect();
    if (tooLarge) {
        return fail(QStringLiteral("Файл списка больше 40 МБ."));
    }
    QStringList nets, domains;
    if (!parse_list(QString::fromUtf8(data), &nets, &domains, canceled)) {
        return fail(QStringLiteral("Загрузка отменена."));
    }
    /* Фильтр при загрузке: широкие сети и порно-домены не доходят до кэша,
     * редактора правил и профилей (решение владельца). */
    const SplitRules::FilterStats dropped = SplitRules::filter_entries(nets, domains);
    if (stats) {
        *stats = dropped;
    }
    const qsizetype count = nets.size() + domains.size();
    if (count == 0) {
        /* Ресурс без единой допустимой записи не загружается совсем:
         * кэш не перезаписывается, правила из него не появляются. */
        return fail(QStringLiteral("Список не содержит допустимых записей "
            "(отфильтровано: широких сетей %1, порно-доменов %2).")
            .arg(dropped.broadNets).arg(dropped.adultDomains));
    }
    if (count > maxEntries) {
        return fail(QStringLiteral("В списке больше 300 000 правил; локальный кэш не изменён."));
    }

    QSaveFile out(path_for(normalized));
    if (!out.open(QIODevice::WriteOnly)) {
        return fail(QStringLiteral("Не удалось записать кэш: %1").arg(out.errorString()));
    }
    for (const QStringList* entries : {&nets, &domains}) {
        for (const QString& entry : *entries) {
            if (canceled && canceled()) {
                out.cancelWriting();
                return fail(QStringLiteral("Загрузка отменена."));
            }
            const QByteArray bytes = (entry + QLatin1Char('\n')).toUtf8();
            if (out.write(bytes) != bytes.size()) {
                return fail(QStringLiteral("Не удалось записать кэш: %1").arg(out.errorString()));
            }
        }
    }
    if (!out.commit()) {
        return fail(QStringLiteral("Не удалось обновить кэш: %1").arg(out.errorString()));
    }
    return int(count);
}

QString group_for_domain(const QString& rule)
{
    const QString host = rule.startsWith(QStringLiteral("*.")) ? rule.mid(2) : rule;
    const QStringList parts = host.split(QLatin1Char('.'));
    if (parts.size() <= 2) {
        return host;
    }
    static const QSet<QString> secondLevel = {
        QStringLiteral("com"), QStringLiteral("co"), QStringLiteral("org"), QStringLiteral("net"),
        QStringLiteral("gov"), QStringLiteral("edu"), QStringLiteral("ac"), QStringLiteral("msk"),
        QStringLiteral("spb")
    };
    const int labels = parts.last().size() == 2 && secondLevel.contains(parts.at(parts.size() - 2)) ? 3 : 2;
    return parts.mid(parts.size() - labels).join(QLatin1Char('.'));
}

static QStringList read_cache(const QString& path, bool* ok = nullptr)
{
    QFile file(path);
    if (ok) {
        *ok = false;
    }
    if (!file.open(QIODevice::ReadOnly) || file.size() > maxBytes) {
        return {};
    }
    QStringList nets, domains;
    while (!file.atEnd()) {
        const QByteArray raw = file.readLine();
        if (raw.size() > 1024) {
            continue;
        }
        const QString line = QString::fromUtf8(raw).trimmed();
        if (!line.isEmpty() && !line.startsWith(QLatin1Char('#'))) {
            // Кэш мог быть записан до появления фильтра загрузки: чистим и его.
            if (!SplitRules::canonical_network(line, true).isEmpty()) {
                nets << line;
            } else {
                domains << line;
            }
            if (nets.size() + domains.size() > maxEntries) {
                return {};
            }
        }
    }
    if (file.error() != QFileDevice::NoError) {
        return {};
    }
    SplitRules::filter_entries(nets, domains);
    if (ok) {
        *ok = true;
    }
    return nets + domains;
}

QStringList load_cached(const QString& url, bool* ok)
{
    return read_cache(path_for(url), ok);
}

QStringList load_urls(const QStringList& urls)
{
    QSet<QString> seen;
    QStringList result;
    for (const QString& url : urls) {
        const QStringList entries = url.startsWith(QStringLiteral("builtin:"))
            ? ListSources::builtin_domains(url) : load_cached(url);
        for (const QString& entry : entries) {
            if (!seen.contains(entry)) {
                seen.insert(entry);
                result << entry;
            }
        }
    }
    return result;
}

QMap<QString, QStringList> grouped_entries(const QStringList& urls)
{
    QMap<QString, QStringList> result;
    for (const QString& entry : load_urls(urls)) {
        const QString domain = SplitRules::canonical_domain(entry);
        if (!domain.isEmpty()) {
            result[group_for_domain(domain)] << domain;
        }
    }
    return result;
}

QStringList load_all()
{
    QStringList result;
    for (const QString& path : stored_files()) {
        result << read_cache(path);
    }
    result.removeDuplicates();
    return result;
}
} // namespace SplitLists
