#ifndef CATALOG_STORE_H
#define CATALOG_STORE_H

#include <QString>
#include <QStringList>
#include <QVector>

#include "services_catalog.h"

/* Catalogs used to live in C++ sources; now they are JSON files under the
 * application data directory. The bundled copies are written on first run, so
 * the data can be edited or replaced without rebuilding the program. */
namespace CatalogStore
{

struct SourceInfo
{
    QString group;
    QString name;
    QString url;
    bool default_enabled = false;
};

/* Directory with services.json / sources.json (created and seeded on demand). */
QString data_dir();
QString services_path();
QString sources_path();

/* Copies bundled defaults when the files are missing. */
void ensure_seeded();

/* Catalogs read from the JSON files (cached until reload()). */
const QVector<ServiceEntry>& services();
const QVector<SourceInfo>& sources();

/* Domains of a built-in preset ("builtin:<id>" or bare id). */
QStringList builtin_domains(const QString& id);

/* Drops the cache so the files are read again. */
void reload();

} // namespace CatalogStore

#endif // CATALOG_STORE_H
