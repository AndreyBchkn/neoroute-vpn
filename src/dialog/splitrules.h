#ifndef SPLITRULES_H
#define SPLITRULES_H

#include <QHostAddress>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QUrl>

namespace SplitRules
{

enum class Mode { All = 0, Include = 1, Exclude = 2 };

inline Mode mode_from_int(int value)
{
    return value == 1 ? Mode::Include : value == 2 ? Mode::Exclude : Mode::All;
}

inline QString canonical_network(const QString& text, bool allowBareIpv4 = false)
{
    static const QRegularExpression ipv4(QStringLiteral(R"(^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$)"));
    const auto match = ipv4.match(text.trimmed());
    if (!match.hasMatch() || (match.captured(2).isEmpty() && !allowBareIpv4)) {
        return {};
    }
    const int prefix = match.captured(2).isEmpty() ? 32 : match.captured(2).toInt();
    if (prefix < 1 || prefix > 32) {
        return {};
    }
    quint32 ip = 0;
    for (const QString& part : match.captured(1).split(QLatin1Char('.'))) {
        const uint octet = part.toUInt();
        if (octet > 255) {
            return {};
        }
        ip = (ip << 8) | octet;
    }
    const quint32 mask = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
    return QHostAddress(ip & mask).toString() + QLatin1Char('/') + QString::number(prefix);
}

inline QString canonical_domain(const QString& text)
{
    QString host = text.trimmed();
    if (host.startsWith(QStringLiteral("https://"), Qt::CaseInsensitive)
        || host.startsWith(QStringLiteral("http://"), Qt::CaseInsensitive)) {
        const QUrl url(host, QUrl::StrictMode);
        if (!url.isValid() || !url.userInfo().isEmpty()) {
            return {};
        }
        host = url.host();
    }
    const bool wildcard = host.startsWith(QStringLiteral("*."));
    if (wildcard) {
        host.remove(0, 2);
    }
    if (host.endsWith(QLatin1Char('.'))) {
        host.chop(1);
    }
    host = QString::fromLatin1(QUrl::toAce(host)).toLower();
    if (host.isEmpty() || host.size() > 253 || !host.contains(QLatin1Char('.'))
        || !canonical_network(host, true).isEmpty()) {
        return {};
    }
    static const QRegularExpression label(QStringLiteral(R"(^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$)"));
    for (const QString& part : host.split(QLatin1Char('.'))) {
        if (!label.match(part).hasMatch()) {
            return {};
        }
    }
    // Reject malformed numeric hosts as well as valid IPv4 addresses.
    if (host.section(QLatin1Char('.'), -1).toUInt() != 0
        || host.section(QLatin1Char('.'), -1).contains(QRegularExpression(QStringLiteral(R"(^[0-9]+$)")))) {
        return {};
    }
    return wildcard ? QStringLiteral("*.") + host : host;
}

inline QStringList rule_tokens(const QString& text)
{
    QStringList result;
    static const QRegularExpression separators(QStringLiteral(R"([,;])"));
    for (QString line : text.split(QLatin1Char('\n'))) {
        const qsizetype comment = line.indexOf(QLatin1Char('#'));
        if (comment >= 0) {
            line.truncate(comment);
        }
        if (line.trimmed().startsWith(QStringLiteral("//"))) {
            continue;
        }
        for (const QString& piece : line.split(separators, Qt::SkipEmptyParts)) {
            const QString token = piece.trimmed();
            if (!token.isEmpty()) {
                result << token;
            }
        }
    }
    return result;
}

struct Rules
{
    QStringList nets;
    QStringList domains;
    QStringList invalidNets;
    QStringList invalidDomains;
    bool valid() const { return invalidNets.isEmpty() && invalidDomains.isEmpty(); }
    bool empty() const { return nets.isEmpty() && domains.isEmpty(); }
};

inline Rules parse(const QString& nets, const QString& domains)
{
    Rules result;
    QSet<QString> seen;
    for (const QString& token : rule_tokens(nets)) {
        const QString rule = canonical_network(token);
        if (rule.isEmpty()) {
            result.invalidNets << token;
        } else if (!seen.contains(rule)) {
            result.nets << rule;
            seen.insert(rule);
        }
    }
    seen.clear();
    for (const QString& token : rule_tokens(domains)) {
        const QString rule = canonical_domain(token);
        if (rule.isEmpty()) {
            result.invalidDomains << token;
        } else if (!seen.contains(rule)) {
            result.domains << rule;
            seen.insert(rule);
        }
    }
    return result;
}

/* «*.example.com» означает и сам example.com, и его поддомены. Так же считает
 * помощник маршрутизации и каталог сервисов: иначе сервис, добавленный из
 * каталога, переставал работать по своему основному адресу. */
/* Широкие CDN-домены: правило вида *.cloudfront.net затягивает в туннель
 * тысячи чужих сервисов (в том числе служебный трафик), потому что один
 * адрес CDN обслуживает много сайтов. Предупреждаем, но не запрещаем. */
inline bool is_broad_cdn_domain(const QString& canonicalRule)
{
    static const char* const broad[] = {
        "cloudfront.net", "amazonaws.com", "akamaized.net", "akamai.net",
        "fastly.net", "cloudflare.net", "cloudflare.com", "azureedge.net",
        "edgekey.net", "edgesuite.net", "googleusercontent.com", "gstatic.com",
        "ggpht.com", "cdn77.org", "bunnycdn.com", "stackpathdns.com"
    };
    QString host = canonicalRule;
    if (host.startsWith(QStringLiteral("*."))) host = host.mid(2);
    for (const char* domain : broad) {
        const QString d = QString::fromLatin1(domain);
        if (host == d || host.endsWith(QLatin1Char('.') + d)) return true;
    }
    return false;
}

/* Слишком широкая сеть: /12 и шире. Порог совпадает с предупреждением
 * редактора правил: такие сети уводят в туннель миллионы чужих адресов. */
inline bool is_broad_network(const QString& canonicalNet)
{
    const int slash = canonicalNet.indexOf(QLatin1Char('/'));
    const int length = slash > 0 ? canonicalNet.mid(slash + 1).toInt() : 32;
    return length >= 1 && length <= 12;
}

/* Порно-ресурсы: по решению владельца не загружаются из списков и
 * вычищаются из установленных профилей. «Сильные» ключи ищем подстрокой
 * в любой метке домена, «слабые» — только точным совпадением метки, чтобы
 * не задевать безобидные имена вроде sussex.ac.uk. */
inline bool is_adult_domain(const QString& canonicalRule)
{
    QString host = canonicalRule;
    if (host.startsWith(QStringLiteral("*."))) {
        host = host.mid(2);
    }
    const QStringList labels = host.split(QLatin1Char('.'));
    if (labels.size() < 2) {
        return false;
    }
    static const QSet<QString> adultTld = {
        QStringLiteral("xxx"), QStringLiteral("adult"), QStringLiteral("porn"),
        QStringLiteral("sex"), QStringLiteral("sexy")
    };
    if (adultTld.contains(labels.last())) {
        return true;
    }
    static const QStringList strong = {
        QStringLiteral("porn"), QStringLiteral("xxx"), QStringLiteral("xnxx"),
        QStringLiteral("xvideos"), QStringLiteral("xhamster"), QStringLiteral("redtube"),
        QStringLiteral("youporn"), QStringLiteral("hentai"), QStringLiteral("stripchat"),
        QStringLiteral("chaturbate"), QStringLiteral("onlyfans"), QStringLiteral("spankbang"),
        QStringLiteral("bongacams"), QStringLiteral("camsoda"), QStringLiteral("cam4"),
        QStringLiteral("beeg"), QStringLiteral("hclips"), QStringLiteral("hqporner"),
        QStringLiteral("porntrex"), QStringLiteral("drtuber"), QStringLiteral("upornia"),
        QStringLiteral("hotmovs"), QStringLiteral("brazzers"), QStringLiteral("hammytv")
    };
    static const QStringList weak = {
        QStringLiteral("sex"), QStringLiteral("nude"), QStringLiteral("nudes"),
        QStringLiteral("escort"), QStringLiteral("escorts"), QStringLiteral("anal"),
        QStringLiteral("tits"), QStringLiteral("boobs"), QStringLiteral("pussy"),
        QStringLiteral("milf"), QStringLiteral("bdsm"), QStringLiteral("erotic"),
        QStringLiteral("erotica"), QStringLiteral("hustler"), QStringLiteral("penthouse"),
        QStringLiteral("playboy"), QStringLiteral("camgirl"), QStringLiteral("camgirls"),
        QStringLiteral("swinger"), QStringLiteral("swingers"), QStringLiteral("femdom"),
        QStringLiteral("nsfw"), QStringLiteral("jerk"), QStringLiteral("wank")
    };
    for (const QString& label : labels) {
        for (const QString& key : strong) {
            if (label.contains(key)) {
                return true;
            }
        }
        for (const QString& key : weak) {
            if (label.compare(key, Qt::CaseInsensitive) == 0) {
                return true;
            }
        }
    }
    return false;
}

/* Итог фильтрации списка записей. */
struct FilterStats
{
    int broadNets = 0;
    int adultDomains = 0;
};

/* Убирает из готовых списков широкие сети и порно-домены. Вызывается и при
 * загрузке списков из сети, и при чтении кэша: старый кэш тоже очищается. */
inline FilterStats filter_entries(QStringList& nets, QStringList& domains)
{
    FilterStats stats;
    QStringList keep;
    keep.reserve(nets.size());
    for (const QString& net : nets) {
        if (is_broad_network(net)) {
            ++stats.broadNets;
        } else {
            keep << net;
        }
    }
    nets = keep;
    keep.clear();
    keep.reserve(domains.size());
    for (const QString& domain : domains) {
        if (is_adult_domain(domain)) {
            ++stats.adultDomains;
        } else {
            keep << domain;
        }
    }
    domains = keep;
    return stats;
}

inline bool matches_domain(const QString& canonicalRule, QString host)
{
    if (host.endsWith(QLatin1Char('.'))) {
        host.chop(1);
    }
    if (canonicalRule.startsWith(QStringLiteral("*."))) {
        const QString suffix = canonicalRule.mid(1); // ".example.com"
        return host.compare(suffix.mid(1), Qt::CaseInsensitive) == 0
            || (host.size() > suffix.size()
                && host.endsWith(suffix, Qt::CaseInsensitive));
    }
    return host.compare(canonicalRule, Qt::CaseInsensitive) == 0;
}

} // namespace SplitRules

#endif // SPLITRULES_H
