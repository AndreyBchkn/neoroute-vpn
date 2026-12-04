#ifndef DNSPROXY_H
#define DNSPROXY_H

#include <QByteArray>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QStringList>

class QUdpSocket;

/* Local DNS interceptor, similar to what HydraRoute does on a router:
 * applications send their queries to 127.0.0.1, we forward them upstream,
 * and for names matching the split-tunnel rules we ask the caller to route
 * the returned addresses through the VPN. */
class DnsProxy : public QObject
{
    Q_OBJECT

public:
    explicit DnsProxy(QObject* parent = nullptr);
    ~DnsProxy() override;

    void set_rules(const QStringList& rules);
    void set_upstream(const QStringList& servers);

    bool start(quint16 port = 53, QString* error = nullptr);
    void stop();
    bool is_running() const;

signals:
    /* Emitted for newly seen addresses of rule-matching names. */
    void routes_needed(const QStringList& addresses);

private slots:
    void on_query();

private:
    void handle_reply(QUdpSocket* socket, const QByteArray& query, const QString& name, bool matched);

    QUdpSocket* server;
    QSet<QString> exact_rules;
    QStringList suffix_rules;
    QStringList upstream_servers;
    QSet<QString> reported_addresses;
};

#endif // DNSPROXY_H
