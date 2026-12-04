#ifndef LIST_SOURCES_H
#define LIST_SOURCES_H

#include <QStringList>
#include <QVector>

namespace ListSources
{
struct Source
{
    QString group;
    QString name;
    QString url;
    bool default_enabled = false;
};

struct State
{
    QString url;
    bool enabled = false;
};

QVector<Source> catalog();
QString default_state();
QVector<State> parse_state(const QString& state);
QString serialize_state(const QVector<State>& state);
QStringList enabled_urls(const QString& state);
QStringList enabled_download_urls(const QString& state);
QStringList builtin_domains(const QString& id);
QString canonical_download_url(const QString& text);
} // namespace ListSources

#endif // LIST_SOURCES_H
