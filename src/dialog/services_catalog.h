#ifndef SERVICES_CATALOG_H
#define SERVICES_CATALOG_H

#include <QString>
#include <QStringList>

/* Built-in catalog of popular services: domains and CIDR subnets that are
 * commonly routed through a VPN. Entries are grouped by category. */
struct ServiceEntry
{
    const char* id;
    const char* name;
    const char* category;
    const char* color;   /* badge color, e.g. "#229ED9" */
    const char* domains; /* space separated */
    const char* cidrs;   /* space separated, may be empty */
};

namespace ServicesCatalog
{
    const ServiceEntry* all();
    int count();

    /* Domains of the given service ids (each prefixed so subdomains match). */
    QStringList domains_for(const QStringList& ids);

    /* CIDR subnets of the given service ids. */
    QStringList cidrs_for(const QStringList& ids);
}

#endif // SERVICES_CATALOG_H

