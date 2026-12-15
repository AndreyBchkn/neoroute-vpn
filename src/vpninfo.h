/*
 * Copyright (C) 2014 Red Hat
 *
 * This file is part of openconnect-gui.
 *
 * openconnect-gui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

#include <QString>
#include <QUrl>
#include <memory>
class QTemporaryFile;
#ifdef _WIN32
#include <winsock2.h>
#else
#include "common.h"
#endif
#if defined(__linux__) || defined(__FreeBSD__)
#define SOCKET int
#endif

class MainWindow;
class StoredServer;

class VpnInfo {
public:
    VpnInfo(QString name, StoredServer* ss, MainWindow* m);
    ~VpnInfo();

    bool setUrl(const QUrl& url);
    int connect();
    void mainloop();
    void get_info(QString& dns, QString& ip, QString& ip6);
    void get_cipher_info(QString& cstp, QString& dtls);
    /* Готовность туннеля: Connected показывается только после настройки
     * интерфейса, иначе интерфейс объявляет успех до создания маршрутов. */
    bool tunnelReady() const { return tunnel_ready; }
    /* Временный сбой транспорта: сеть недоступна, форма входа не показывалась
     * и сертификат сервера не отвергался. Только такие попытки повторяются. */
    bool transientConnectFailure() const { return transient_failure; }
    bool certificateRejected() const { return certificate_rejected; }
    SOCKET get_cmd_fd() const;
    void reset_vpn();
    bool get_minimize() const;

    QString last_err;
    QUrl mUrl;
    MainWindow* m;
    StoredServer* ss;
    struct openconnect_info* vpninfo;
    unsigned int authgroup_set;
    unsigned int password_set;
    unsigned int form_attempt;
    unsigned int form_pass_attempt;
    bool tunnel_ready = false;
    bool transient_failure = false;
    bool certificate_rejected = false;
    QString pending_password;
    QString pending_username;
    QString rejected_cert_hash;

    void notify_connected();
    QString routeSessionId;
    QString routeContextPath;
    QString routeScriptPath;
    QString routeLogPath;
    QString routeMode;
    bool routeSetupFailed = false;
    void logVpncScriptOutput();
    QByteArray generateUniqueInterfaceName();

private:
    std::unique_ptr<QTemporaryFile> trustFile;
    SOCKET cmd_fd;
};

