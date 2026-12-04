#include "catalog_store.h"

#include <QDir>
#include <QFile>
#include <QSaveFile>
#include <QHash>
#include <QJsonArray>
#include <QSet>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>

namespace CatalogStore
{

namespace
{

/* Parsed data is kept in static containers: ServiceEntry stores raw pointers,
 * so the backing strings must stay alive for the whole program lifetime. */
QVector<ServiceEntry> g_services;
QVector<QByteArray> g_service_strings;
QVector<SourceInfo> g_sources;
QHash<QString, QStringList> g_builtin;
bool g_loaded = false;

QString read_text(const QString& path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return QString();
    }
    return QString::fromUtf8(file.readAll());
}

bool copy_resource(const QString& resource, const QString& target)
{
    QFile source(resource);
    if (!source.open(QIODevice::ReadOnly)) {
        return false;
    }
    QFile out(target);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    out.write(source.readAll());
    return true;
}

QByteArray* intern(const QString& text)
{
    g_service_strings << text.toUtf8();
    return &g_service_strings.last();
}

void parse_services(const QString& json)
{
    g_services.clear();
    g_service_strings.clear();

    const QJsonDocument document = QJsonDocument::fromJson(json.toUtf8());
    const QJsonArray items = document.object().value(QStringLiteral("services")).toArray();
    for (const QJsonValue& value : items) {
        const QJsonObject object = value.toObject();
        QStringList domains;
        for (const QJsonValue& d : object.value(QStringLiteral("domains")).toArray()) {
            domains << d.toString();
        }
        QStringList cidrs;
        for (const QJsonValue& c : object.value(QStringLiteral("cidrs")).toArray()) {
            cidrs << c.toString();
        }

        ServiceEntry entry;
        entry.id = intern(object.value(QStringLiteral("id")).toString())->constData();
        entry.name = intern(object.value(QStringLiteral("name")).toString())->constData();
        entry.category = intern(object.value(QStringLiteral("category")).toString())->constData();
        entry.color = intern(object.value(QStringLiteral("color")).toString())->constData();
        entry.domains = intern(domains.join(QLatin1Char(' ')))->constData();
        entry.cidrs = intern(cidrs.join(QLatin1Char(' ')))->constData();
        g_services << entry;
    }
}

void parse_sources(const QString& json)
{
    g_sources.clear();
    g_builtin.clear();

    const QJsonDocument document = QJsonDocument::fromJson(json.toUtf8());
    const QJsonObject root = document.object();

    for (const QJsonValue& value : root.value(QStringLiteral("sources")).toArray()) {
        const QJsonObject object = value.toObject();
        SourceInfo info;
        info.group = object.value(QStringLiteral("group")).toString();
        info.name = object.value(QStringLiteral("name")).toString();
        info.url = object.value(QStringLiteral("url")).toString();
        info.default_enabled = object.value(QStringLiteral("default")).toBool();
        g_sources << info;
    }

    const QJsonObject builtin = root.value(QStringLiteral("builtin")).toObject();
    for (auto it = builtin.constBegin(); it != builtin.constEnd(); ++it) {
        QStringList domains;
        for (const QJsonValue& d : it.value().toArray()) {
            domains << d.toString();
        }
        g_builtin.insert(it.key(), domains);
    }
}

/* Extra services downloaded from the RockBlack repository: their subnets and
 * domains are merged into matching built-in services by name. */
void merge_extra(const QString& json)
{
    const QJsonDocument document = QJsonDocument::fromJson(json.toUtf8());
    const QJsonArray items = document.object().value(QStringLiteral("services")).toArray();

    for (const QJsonValue& value : items) {
        const QJsonObject object = value.toObject();
        const QString name = object.value(QStringLiteral("name")).toString();
        if (name.isEmpty()) {
            continue;
        }

        QStringList extraDomains;
        for (const QJsonValue& d : object.value(QStringLiteral("domains")).toArray()) {
            extraDomains << d.toString();
        }
        QStringList extraCidrs;
        for (const QJsonValue& c : object.value(QStringLiteral("cidrs")).toArray()) {
            extraCidrs << c.toString();
        }

        int existing = -1;
        for (int i = 0; i < g_services.size(); i++) {
            if (QString::fromUtf8(g_services.at(i).name).compare(name, Qt::CaseInsensitive) == 0) {
                existing = i;
                break;
            }
        }

        if (existing >= 0) {
            QStringList domains = QString::fromUtf8(g_services.at(existing).domains).split(QLatin1Char(' '), Qt::SkipEmptyParts);
            for (const QString& d : extraDomains) {
                if (!domains.contains(d)) {
                    domains << d;
                }
            }
            QStringList cidrs = QString::fromUtf8(g_services.at(existing).cidrs).split(QLatin1Char(' '), Qt::SkipEmptyParts);
            for (const QString& c : extraCidrs) {
                if (!cidrs.contains(c)) {
                    cidrs << c;
                }
            }
            g_services[existing].domains = intern(domains.join(QLatin1Char(' ')))->constData();
            g_services[existing].cidrs = intern(cidrs.join(QLatin1Char(' ')))->constData();
            continue;
        }

        ServiceEntry entry;
        entry.id = intern(object.value(QStringLiteral("id")).toString())->constData();
        entry.name = intern(name)->constData();
        entry.category = intern(object.value(QStringLiteral("category")).toString())->constData();
        entry.color = intern(object.value(QStringLiteral("color")).toString())->constData();
        entry.domains = intern(extraDomains.join(QLatin1Char(' ')))->constData();
        entry.cidrs = intern(extraCidrs.join(QLatin1Char(' ')))->constData();
        g_services << entry;
    }
}
void load()
{
    if (g_loaded) {
        return;
    }
    ensure_seeded();
    parse_services(read_text(services_path()));
    parse_sources(read_text(sources_path()));

    const QString extra = data_dir() + QStringLiteral("/rockblack.json");
    if (QFile::exists(extra)) {
        merge_extra(read_text(extra));
    }
    g_loaded = true;
}

} // namespace

QString data_dir()
{
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    const QString dir = base + QStringLiteral("/catalog");
    QDir().mkpath(dir);
    return dir;
}

QString services_path()
{
    return data_dir() + QStringLiteral("/services.json");
}

QString sources_path()
{
    return data_dir() + QStringLiteral("/sources.json");
}

/* Новые сервисы, появившиеся в программе, добавляем в уже существующий файл
 * каталога: иначе после обновления их просто не видно, пока не удалишь файл.
 * Пользовательские правки и удалённые им записи при этом сохраняются. */
static void merge_bundled_services()
{
    QFile local(services_path());
    if (!local.open(QIODevice::ReadOnly)) {
        return;
    }
    QJsonDocument localDoc = QJsonDocument::fromJson(local.readAll());
    local.close();
    if (!localDoc.isObject()) {
        return;
    }

    QFile bundled(QStringLiteral(":/catalog/services.json"));
    if (!bundled.open(QIODevice::ReadOnly)) {
        return;
    }
    const QJsonDocument bundledDoc = QJsonDocument::fromJson(bundled.readAll());
    bundled.close();
    if (!bundledDoc.isObject()) {
        return;
    }

    QJsonObject root = localDoc.object();
    QJsonArray services = root.value(QStringLiteral("services")).toArray();

    QSet<QString> known;
    for (const QJsonValue& value : services) {
        known.insert(value.toObject().value(QStringLiteral("id")).toString());
    }

    bool changed = false;
    for (const QJsonValue& value : bundledDoc.object().value(QStringLiteral("services")).toArray()) {
        const QJsonObject service = value.toObject();
        const QString id = service.value(QStringLiteral("id")).toString();
        if (id.isEmpty() || known.contains(id)) {
            continue;
        }
        services.append(service);
        known.insert(id);
        changed = true;
    }
    if (!changed) {
        return;
    }

    root.insert(QStringLiteral("services"), services);
    QSaveFile out(services_path());
    if (out.open(QIODevice::WriteOnly)) {
        out.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
        out.commit();
    }
}

void ensure_seeded()
{
    if (!QFile::exists(services_path())) {
        copy_resource(QStringLiteral(":/catalog/services.json"), services_path());
    } else {
        merge_bundled_services();
    }
    if (!QFile::exists(sources_path())) {
        copy_resource(QStringLiteral(":/catalog/sources.json"), sources_path());
    }
}

const QVector<ServiceEntry>& services()
{
    load();
    return g_services;
}

const QVector<SourceInfo>& sources()
{
    load();
    return g_sources;
}

QStringList builtin_domains(const QString& id)
{
    load();
    QString key = id;
    if (key.startsWith(QStringLiteral("builtin:"))) {
        key = key.mid(8);
    }
    return g_builtin.value(key);
}

void reload()
{
    g_loaded = false;
    g_services.clear();
    g_service_strings.clear();
    g_sources.clear();
    g_builtin.clear();
}

} // namespace CatalogStore

