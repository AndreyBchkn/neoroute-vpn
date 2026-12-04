#include "services_catalog.h"

#include "catalog_store.h"

namespace ServicesCatalog
{

static QStringList expand(const QStringList& ids, bool domains)
{
    QStringList result;
    for (const ServiceEntry& e : CatalogStore::services()) {
        if (!ids.contains(QString::fromLatin1(e.id))) {
            continue;
        }
        const QString raw = QString::fromLatin1(domains ? e.domains : e.cidrs);
        for (const QString& item : raw.split(QLatin1Char(' '), Qt::SkipEmptyParts)) {
            if (domains) {
                result << (item.startsWith(QLatin1Char('*')) ? item : QStringLiteral("*.") + item);
            } else {
                result << item;
            }
        }
    }
    result.removeDuplicates();
    return result;
}

const ServiceEntry* all()
{
    const QVector<ServiceEntry>& list = CatalogStore::services();
    return list.constData();
}

int count()
{
    return CatalogStore::services().size();
}

QStringList domains_for(const QStringList& ids)
{
    return expand(ids, true);
}

QStringList cidrs_for(const QStringList& ids)
{
    return expand(ids, false);
}

} // namespace ServicesCatalog
