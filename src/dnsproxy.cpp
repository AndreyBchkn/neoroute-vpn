#include "dnsproxy.h"

#include <QHostAddress>
#include <QUdpSocket>
#include <QTimer>

namespace
{

/* Reads a (possibly compressed) DNS name starting at *offset. */
QString read_name(const QByteArray& buf, int* offset)
{
    QStringList labels;
    int pos = *offset;
    int guard = 0;

    while (pos >= 0 && pos < buf.size() && guard++ < 128) {
        const int len = static_cast<unsigned char>(buf.at(pos));
        if (len == 0) {
            pos++;
            break;
        }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= buf.size()) {
                break;
            }
            const int pointer = ((len & 0x3F) << 8) | static_cast<unsigned char>(buf.at(pos + 1));
            if (offset != nullptr && guard == 1) {
                *offset = pos + 2;
            }
            pos = pointer;
            continue;
        }
        if (pos + 1 + len > buf.size()) {
            break;
        }
        labels << QString::fromLatin1(buf.mid(pos + 1, len));
        pos += 1 + len;
    }

    if (offset != nullptr && guard == 1) {
        *offset = pos;
    }
    return labels.join(QLatin1Char('.')).toLower();
}

/* Collects A records from a DNS response. */
QStringList read_a_records(const QByteArray& buf)
{
    QStringList result;
    if (buf.size() < 12) {
        return result;
    }

    const int qdcount = (static_cast<unsigned char>(buf.at(4)) << 8) | static_cast<unsigned char>(buf.at(5));
    const int ancount = (static_cast<unsigned char>(buf.at(6)) << 8) | static_cast<unsigned char>(buf.at(7));

    int pos = 12;
    for (int i = 0; i < qdcount; i++) {
        read_name(buf, &pos);
        pos += 4;
        if (pos > buf.size()) {
            return result;
        }
    }

    for (int i = 0; i < ancount && pos + 10 <= buf.size(); i++) {
        read_name(buf, &pos);
        if (pos + 10 > buf.size()) {
            break;
        }
        const int type = (static_cast<unsigned char>(buf.at(pos)) << 8) | static_cast<unsigned char>(buf.at(pos + 1));
        const int rdlen = (static_cast<unsigned char>(buf.at(pos + 8)) << 8) | static_cast<unsigned char>(buf.at(pos + 9));
        pos += 10;
        if (pos + rdlen > buf.size()) {
            break;
        }
        if (type == 1 && rdlen == 4) {
            const QHostAddress addr(reinterpret_cast<const quint8*>(buf.constData() + pos));
            result << addr.toString();
        }
        pos += rdlen;
    }

    return result;
}

} // namespace

DnsProxy::DnsProxy(QObject* parent)
    : QObject(parent)
    , server(nullptr)
{
}

DnsProxy::~DnsProxy()
{
    stop();
}

void DnsProxy::set_rules(const QStringList& rules)
{
    this->exact_rules.clear();
    this->suffix_rules.clear();

    for (const QString& raw : rules) {
        QString item = raw.trimmed().toLower();
        if (item.isEmpty()) {
            continue;
        }
        if (item.startsWith(QStringLiteral("*."))) {
            this->suffix_rules << item.mid(1); /* keep the leading dot */
        } else if (item.contains(QLatin1Char('*'))) {
            this->suffix_rules << item;
        } else {
            this->exact_rules.insert(item);
        }
    }
}

void DnsProxy::set_upstream(const QStringList& servers)
{
    this->upstream_servers = servers;
}

bool DnsProxy::is_running() const
{
    return this->server != nullptr;
}

bool DnsProxy::start(quint16 port, QString* error)
{
    this->stop();

    this->server = new QUdpSocket(this);
    if (!this->server->bind(QHostAddress::LocalHost, port)) {
        if (error != nullptr) {
            *error = this->server->errorString();
        }
        delete this->server;
        this->server = nullptr;
        return false;
    }

    connect(this->server, &QUdpSocket::readyRead, this, &DnsProxy::on_query);
    return true;
}

void DnsProxy::stop()
{
    if (this->server != nullptr) {
        this->server->close();
        delete this->server;
        this->server = nullptr;
    }
    this->reported_addresses.clear();
}

void DnsProxy::on_query()
{
    while (this->server != nullptr && this->server->hasPendingDatagrams()) {
        QByteArray query;
        query.resize(int(this->server->pendingDatagramSize()));
        QHostAddress client;
        quint16 client_port = 0;
        if (this->server->readDatagram(query.data(), query.size(), &client, &client_port) < 0) {
            continue;
        }
        if (query.size() < 12) {
            continue;
        }

        const QString name = read_name(query, nullptr);
        bool matched = this->exact_rules.contains(name);
        if (!matched) {
            for (const QString& suffix : this->suffix_rules) {
                if (suffix.startsWith(QLatin1Char('.'))) {
                    if (name.endsWith(suffix)) {
                        matched = true;
                        break;
                    }
                } else if (name.contains(suffix)) {
                    matched = true;
                    break;
                }
            }
        }

        if (this->upstream_servers.isEmpty()) {
            /* Nothing to forward to: answer with SERVFAIL so clients retry elsewhere */
            QByteArray reply = query;
            reply[2] = static_cast<char>(reply.at(2) | 0x80);
            reply[3] = static_cast<char>(0x02);
            this->server->writeDatagram(reply, client, client_port);
            continue;
        }

        auto* upstream = new QUdpSocket(this);
        upstream->connectToHost(this->upstream_servers.first().isEmpty()
                                    ? QHostAddress(QStringLiteral("8.8.8.8"))
                                    : QHostAddress(this->upstream_servers.first()),
                                quint16(this->upstream_servers.size() > 1 ? this->upstream_servers.at(1).toUShort() : 53));

        QTimer::singleShot(4000, upstream, [upstream]() {
            if (upstream->state() == QAbstractSocket::ConnectedState) {
                upstream->abort();
                upstream->deleteLater();
            }
        });

        upstream->write(query);

        auto* proxy_server = this->server;
        connect(upstream, &QUdpSocket::readyRead, this, [this, upstream, proxy_server, client, client_port, query, name, matched]() {
            while (upstream->hasPendingDatagrams()) {
                QByteArray reply;
                reply.resize(int(upstream->pendingDatagramSize()));
                upstream->readDatagram(reply.data(), reply.size());

                if (matched) {
                    const QStringList addresses = read_a_records(reply);
                    QStringList fresh;
                    for (const QString& addr : addresses) {
                        if (!this->reported_addresses.contains(addr)) {
                            this->reported_addresses.insert(addr);
                            fresh << addr;
                        }
                    }
                    if (!fresh.isEmpty()) {
                        emit routes_needed(fresh);
                    }
                }

                if (proxy_server != nullptr) {
                    proxy_server->writeDatagram(reply, client, client_port);
                }
                upstream->deleteLater();
            }
        });
    }
}
