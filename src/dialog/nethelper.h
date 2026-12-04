#ifndef NETHELPER_H
#define NETHELPER_H

#include <QString>
#include <QStringList>
#include <QtGlobal>

/* Thin wrappers around Windows networking APIs.
 * The previous implementation spawned PowerShell for every route change and for
 * reading the DNS cache; that cost a process launch each time (and an antivirus
 * scan). These calls run in-process and are effectively free. */
namespace NetHelper
{

/* Index of the interface that owns the given IPv4 address (0 when not found). */
quint32 interface_index_for_ip(const QString& ip);

/* Default route (0.0.0.0/0) on the given interface. */
bool delete_default_route_on(quint32 ifindex);

/* /32 route to a host: next hop 0.0.0.0 means "on link" (VPN adapter),
 * otherwise the packet is sent to that gateway (physical adapter). */
bool add_host_route(quint32 ifindex, const QString& ip, const QString& next_hop = QString());

/* Route to a network given as "a.b.c.d/len" (len defaults to 32). */
bool add_prefix_route(quint32 ifindex, const QString& prefix, const QString& next_hop = QString());
bool delete_host_route(quint32 ifindex, const QString& ip);

/* Last error returned by CreateIpForwardEntry2 (0 when the last call succeeded). */
unsigned long last_route_error();

/* Gateway and interface of the current physical (non VPN) default route. */
bool physical_default_route(quint32* ifindex, QString* gateway);

/* Names currently present in the DNS client cache (A records only). */
QStringList cached_names();

/* Answers for a name taken from the cache only, without network queries. */
QStringList cached_addresses(const QString& name);

} // namespace NetHelper

#endif // NETHELPER_H


