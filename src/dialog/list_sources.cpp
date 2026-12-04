#include "list_sources.h"
#include "catalog_store.h"

#include <QHash>
#include <QUrl>

namespace ListSources
{
QString canonical_download_url(const QString& text)
{
    QUrl url(text.trimmed(), QUrl::StrictMode);
    if (!url.isValid() || url.host().isEmpty() || !url.userInfo().isEmpty()
        || (url.scheme() != QLatin1String("http") && url.scheme() != QLatin1String("https"))) {
        return {};
    }
    url.setFragment(QString());
    return QString::fromLatin1(url.toEncoded(QUrl::FullyEncoded));
}

static QString canonical_source_url(const QString& text)
{
    if (text.startsWith(QStringLiteral("builtin:")) && text.size() > 8) {
        return text;
    }
    return canonical_download_url(text);
}

QVector<Source> catalog()
{
    QVector<Source> entries;
    for (const CatalogStore::SourceInfo& info : CatalogStore::sources()) {
        const QString url = canonical_source_url(info.url.trimmed());
        if (!url.isEmpty()) {
            entries.append({info.group, info.name, url, info.default_enabled});
        }
    }
    return entries;
}

QString default_state()
{
    QVector<State> states;
    for (const Source& source : catalog()) {
        states.append({source.url, source.default_enabled});
    }
    return serialize_state(states);
}

QVector<State> parse_state(const QString& state)
{
    QVector<State> result;
    QHash<QString, qsizetype> rowByUrl;
    for (const QString& raw : state.split(QLatin1Char('\n'))) {
        const QString line = raw.trimmed();
        if (line.isEmpty()) {
            continue;
        }
        const qsizetype sep = line.indexOf(QLatin1Char('|'));
        const QString flag = sep < 0 ? QStringLiteral("1") : line.left(sep).trimmed();
        if (flag != QLatin1String("0") && flag != QLatin1String("1")) {
            continue;
        }
        const QString url = canonical_source_url((sep < 0 ? line : line.mid(sep + 1)).trimmed());
        if (url.isEmpty()) {
            continue;
        }
        const bool enabled = flag == QLatin1String("1");
        const auto existing = rowByUrl.constFind(url);
        if (existing == rowByUrl.cend()) {
            rowByUrl.insert(url, result.size());
            result.append({url, enabled});
        } else {
            result[*existing].enabled = enabled;
        }
    }
    return result;
}

QString serialize_state(const QVector<State>& state)
{
    QStringList lines;
    for (const State& entry : state) {
        lines << QStringLiteral("%1|%2").arg(entry.enabled ? 1 : 0).arg(entry.url);
    }
    return lines.join(QLatin1Char('\n'));
}

QStringList builtin_domains(const QString& id)
{
    return CatalogStore::builtin_domains(id);
}

QStringList enabled_urls(const QString& state)
{
    QStringList out;
    for (const State& entry : parse_state(state.trimmed().isEmpty() ? default_state() : state)) {
        if (entry.enabled) {
            out << entry.url;
        }
    }
    return out;
}

QStringList enabled_download_urls(const QString& state)
{
    QStringList out;
    for (const QString& url : enabled_urls(state)) {
        if (!url.startsWith(QStringLiteral("builtin:"))) {
            out << url;
        }
    }
    return out;
}
} // namespace ListSources
