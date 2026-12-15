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

#include "keypair.h"

class StoredServer {
public:
    StoredServer();
    ~StoredServer();

    int load(QString& name);
    int save();
    // Worker writes are field-scoped and must not recreate or overwrite edited profiles.
    int saveAuthentication(const QString& password);
    int saveUsername(const QString& username);
    int saveTokenCounter(const QString& expected, const QString& updated);
    int saveLearnedIps();
    bool has_client_credentials() const;
    /* Явно одобренный пользователем отпечаток сертификата сервера.
     * Пустая строка — сертификат ещё не закреплён. */
    const QString& get_neoroute_pin() const;
    void set_neoroute_pin(const QString& pin);
    bool has_ca_cert() const;

    const QString& get_username() const;
    void set_username(const QString& username);

    const QString& get_password() const;
    void set_password(const QString& password);

    const QString& get_groupname() const;
    void set_groupname(const QString& groupname);

    const QString& get_server_gateway() const;
    void set_server_gateway(const QString& server_gateway);

    const QString& get_label() const;
    void set_label(const QString& label);

    bool get_disable_udp() const;
    void set_disable_udp(bool v);

    QString get_cert_file();
    QString get_key_file();
    QString get_key_url() const;
    QString get_ca_cert_file();

    void clear_cert();
    void clear_key();
    void clear_ca();
    void clear_password();
    void clear_groupname();
    void clear_server_pin();

    QString get_client_cert_pin();
    int set_client_cert(const QString& filename);

    QString get_ca_cert_pin();
    int set_ca_cert(const QString& filename);

    bool get_batch_mode() const;
    int get_split_mode() const;
    void set_split_mode(const int mode);
    QString get_split_nets() const;
    void set_split_nets(const QString& nets);
    QString get_split_domains() const;
    bool get_split_watch_dns() const;
    QString get_split_list_urls() const;
    void set_split_list_urls(const QString& urls);
    bool get_split_lists_auto() const;
    QString get_split_learned_ips() const;
    void set_split_learned_ips(const QString& ips);
    void set_split_lists_auto(const bool autoRefresh);
    void set_split_watch_dns(const bool watch);
    void set_split_domains(const QString& domains);
    void set_batch_mode(const bool mode);

    bool get_minimize() const;
    void set_minimize(const bool t);

    bool get_proxy() const;
    void set_proxy(const bool t);

    int get_reconnect_timeout() const;
    void set_reconnect_timeout(const int timeout);

    int get_dtls_reconnect_timeout() const;
    void set_dtls_reconnect_timeout(const int timeout);

    QString get_token_str();
    void set_token_str(const QString& str);

    int get_token_type();
    void set_token_type(const int type);

    const QString&  get_protocol_name() const;
    void set_protocol_name(const QString name);

    bool server_pin_algo_is_legacy(void);
    unsigned get_server_pin(QByteArray& hash) const;
    void get_server_pin(QString& hash) const;
    void set_server_pin(const unsigned algo, const QByteArray& hash);

    bool client_is_complete() const;

    void set_window(QWidget* w);

    int set_client_key(const QString& filename);

    QString m_last_err;
    QString m_neoroute_pin;

    const QString& get_interface_name() const;
    void set_interface_name(const QString& interface_name);

    const QString& get_vpnc_script_filename() const;
    void set_vpnc_script_filename(const QString& vpnc_script_filename);

    int get_log_level();
    void set_log_level(const int log_level);

private:
    bool m_batch_mode;
    bool m_minimize_on_connect;
    bool m_proxy;
    bool m_disable_udp;
    int m_reconnect_timeout;
    int m_dtls_attempt_period;
    QString m_username;
    QString m_loaded_username;
    QString m_loaded_groupname;
    QString m_loaded_gateway;
    QString m_loaded_label;
    QString m_password;
    QByteArray m_loaded_password_blob;
    QByteArray m_loaded_token_blob;
    bool m_group_changed = false;
    bool m_ca_changed = false;
    bool m_cert_changed = false;
    bool m_key_changed = false;
    bool m_token_changed = false;
    QString m_groupname;
    QString m_server_gateway;
    QString m_token_string;
    QString m_label;
    int m_token_type;
    QString m_protocol_name;
    QByteArray m_server_pin;
    unsigned m_server_pin_algo;
    Cert m_ca_cert;
    KeyPair m_client;
    QString m_interface_name;
    QString m_vpnc_script_filename;
    int m_log_level;
    int m_split_mode;
    QString m_split_nets;
    QString m_split_domains;
    bool m_split_watch_dns;
    QString m_split_list_urls;
    bool m_split_lists_auto;
    QString m_split_learned_ips;
};




