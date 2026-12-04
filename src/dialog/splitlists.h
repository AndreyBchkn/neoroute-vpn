#ifndef SPLITLISTS_H
#define SPLITLISTS_H

#include <QString>
#include <QStringList>

#include "splitrules.h"
#include <QMap>
#include <functional>

/* Downloading and storing ready-made rule lists (domains / CIDR) from the net,
 * e.g. community blocklists on GitHub. Files are kept under the app data dir. */
namespace SplitLists
{
    QString lists_dir();

    /* Downloads one URL into the lists dir. Returns number of parsed entries
     * or -1 on error (err is filled). stats, if given, receives how many
     * entries were dropped by the load-time filter (broad nets, adult). */
    int download(const QString& url, QString* err,
                 const std::function<bool()>& canceled = {},
                 SplitRules::FilterStats* stats = nullptr);

    /* Read one verified cache file; ok=false for a missing or unreadable cache. */
    QStringList load_cached(const QString& url, bool* ok = nullptr);
    QString group_for_domain(const QString& canonicalDomain);

    /* All entries from every stored list file. */
    QStringList load_all();

    /* Entries of the given sources: http URLs (downloaded files) and
     * built-in presets ("builtin:<id>"). */
    QStringList load_urls(const QStringList& urls);

    QString path_for(const QString& url);

    /* Entries of the given sources grouped by base domain: "youtube.com" ->
     * {"youtube.com", "www.youtube.com", ...}. Used to show downloaded lists
     * as selectable resources in the catalog. */
    QMap<QString, QStringList> grouped_entries(const QStringList& urls);

    /* Splits a text blob into rules: CIDR lines and domain lines (with
     * optional '*' masks). Comments and empty lines are skipped. */
    void parse_text(const QString& text, QStringList* nets, QStringList* domains);

    QStringList stored_files();

    void remove_all();
}

#endif // SPLITLISTS_H


