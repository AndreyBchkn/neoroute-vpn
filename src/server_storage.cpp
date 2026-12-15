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

#include "server_storage.h"
#include "cryptdata.h"
#include "common.h"
#include <OcSettings.h>
#include <cstdio>
#include <mutex>
#include <QUuid>

namespace {
// QSettings instances are thread-local to each call; serialize application writes
// so a live worker cannot overwrite fields deleted or edited by the UI.
std::mutex profileWriteMutex;
}

StoredServer::~StoredServer(void)
{
}

StoredServer::StoredServer()
    : m_batch_mode{ false },
  m_split_mode{ 0 },
  m_split_watch_dns{ true },
  m_split_lists_auto{ false }
    , m_minimize_on_connect{ false }
    , m_proxy{ false }
    , m_disable_udp{ false }
    , m_reconnect_timeout{ 300 }
    , m_dtls_attempt_period{ 25 }
    , m_server_pin_algo(0)
    , m_log_level (-1)
{
    set_window(nullptr);
}

// LCA: drop this define from whole project...
#define PREFIX "server:"

void StoredServer::clear_password()
{
    this->m_password.clear();
}

void StoredServer::clear_groupname()
{
    this->m_groupname.clear();
}

void StoredServer::clear_cert()
{
    this->m_client.cert.clear();
}

void StoredServer::clear_key()
{
    this->m_client.key.clear();
}

void StoredServer::clear_ca()
{
    this->m_ca_cert.clear();
}

void StoredServer::clear_server_pin()
{
    this->m_server_pin.clear();
    this->m_server_pin_algo = 0;
    /* Кнопка «Сбросить отпечаток сервера» обязана снимать и новый пин
     * (neoroute-pin), иначе профиль остаётся закреплённым в реестре. */
    this->m_neoroute_pin.clear();
}

QString StoredServer::get_cert_file()
{
    QString File;
    if (this->m_client.cert.is_ok()) {
        this->m_client.cert.tmpfile_export(File);
    }
    return File;
}

QString StoredServer::get_key_file()
{
    QString File;
    if (this->m_client.key.is_ok()) {
        this->m_client.key.tmpfile_export(File);
    }
    return File;
}

QString StoredServer::get_key_url() const
{
    QString File;
    if (this->m_client.key.is_ok()) {
        this->m_client.key.get_url(File);
    }
    return File;
}

QString StoredServer::get_ca_cert_file()
{
    QString File;
    if (this->m_ca_cert.is_ok()) {
        this->m_ca_cert.tmpfile_export(File);
    }
    return File;
}

int StoredServer::set_ca_cert(const QString& filename)
{
    int ret = this->m_ca_cert.import_file(filename);
    this->m_last_err = this->m_ca_cert.last_err;
    return ret;
}

int StoredServer::set_client_cert(const QString& filename)
{
    int ret = this->m_client.import_cert(filename);
    this->m_last_err = this->m_client.last_err;

    if (ret != 0) {
        ret = this->m_client.import_pfx(filename);
        this->m_last_err = this->m_client.last_err;
    }
    return ret;
}

int StoredServer::set_client_key(const QString& filename)
{
    int ret = this->m_client.import_key(filename);
    this->m_last_err = this->m_client.last_err;
    return ret;
}

bool StoredServer::server_pin_algo_is_legacy(void)
{
    if (this->m_server_pin_algo != GNUTLS_DIG_SHA256)
        return true;
    else
        return false;
}

void StoredServer::get_server_pin(QString& hash) const
{
    if (this->m_server_pin_algo == 0) {
        hash = "";
    } else {
        if (this->m_server_pin_algo == GNUTLS_DIG_SHA256) {
            hash = "pin-sha256:";
            hash += this->m_server_pin.toBase64();
        } else {
            hash = gnutls_mac_get_name((gnutls_mac_algorithm_t)this->m_server_pin_algo);
            hash += ":";
            hash += this->m_server_pin.toHex();
        }
    }
}

// Returns: < 0 on error to load
//          0 if no entry existed
//          1 if an entry existed
int StoredServer::load(QString& name)
{
    this->m_label = name;
    OcSettings settings;
    int rval = 1;
    const bool existing = settings.childGroups().contains(PREFIX + name);

    settings.beginGroup(PREFIX + name);
    m_credential_id = settings.value(QStringLiteral("neoroute-id")).toString();
    if (m_credential_id.isEmpty()) {
        m_credential_id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        if (existing) {
            settings.setValue(QStringLiteral("neoroute-id"), m_credential_id);
            settings.sync();
            if (settings.status() != QSettings::NoError) {
                m_last_err = QStringLiteral("не удалось сохранить идентификатор профиля для Keychain");
                rval = -1;
            }
        }
    }

    this->m_server_gateway = settings.value("server").toString();
    if (this->m_server_gateway.isEmpty() == true) {
        this->m_server_gateway = name;
        rval = 0;
    }

    this->m_username = settings.value("username").toString();
    this->m_batch_mode = settings.value("batch", false).toBool();
    this->m_split_mode = settings.value("split-mode", 0).toInt();
    this->m_split_nets = settings.value("split-nets").toString();
    this->m_split_domains = settings.value("split-domains").toString();
    this->m_split_watch_dns = settings.value("split-watch-dns", true).toBool();
    this->m_split_list_urls = settings.value("split-list-urls").toString();
    this->m_split_lists_auto = settings.value("split-lists-auto", false).toBool();
    this->m_split_learned_ips = settings.value("split-learned-ips").toString();
    this->m_proxy = settings.value("proxy", false).toBool();
    this->m_disable_udp = settings.value("disable-udp", false).toBool();
    this->m_minimize_on_connect = settings.value("minimize-on-connect", false).toBool();
    this->m_reconnect_timeout = settings.value("reconnect-timeout", 300).toInt();
    this->m_dtls_attempt_period = settings.value("dtls_attempt_period", 25).toInt();

    bool ret = false;

    if (this->m_batch_mode == true) {
        this->m_groupname = settings.value("groupname").toString();
        ret = CryptData::decodeProfileSecret(m_credential_id, this->m_server_gateway,
            QStringLiteral("password"),
            settings.value("password").toByteArray(),
            this->m_password);
        if (ret == false) {
            m_last_err = QStringLiteral("не удалось расшифровать сохранённый пароль "
            "(секрет привязан к другому компьютеру или пользователю Windows)");
            rval = -1;
        }
    }

    QByteArray data;
    data = settings.value("ca-cert").toString().toUtf8();
    if (data.isEmpty() == false && this->m_ca_cert.import_pem(data) < 0) {
        this->m_last_err = this->m_ca_cert.last_err;
        rval = -1;
    }

    data = settings.value("client-cert").toString().toUtf8();
    if (data.isEmpty() == false && this->m_client.cert.import_pem(data) < 0) {
        this->m_last_err = this->m_client.cert.last_err;
        rval = -1;
    }

    QString str;
    const QString rawKey = settings.value("client-key").toString();
    ret = CryptData::decodeProfileSecret(m_credential_id, this->m_server_gateway,
        QStringLiteral("client-key"), rawKey.toUtf8(), str);
    if (ret == false) {
        /* Ревью: профили старых версий хранили закрытый ключ открытым текстом.
         * Принимаем старый формат, чтобы профиль загружался; при ближайшем
         * сохранении ключ перезаписывается в зашифрованном виде (DPAPI). */
        if (rawKey.contains(QStringLiteral("-----BEGIN"))) {
            str = rawKey;
        } else {
            m_last_err = QStringLiteral("не удалось расшифровать сохранённый ключ клиента "
                "(секрет привязан к другому компьютеру или пользователю Windows — "
                "настройте профиль на этом компьютере заново)");
            rval = -1;
        }
    }

    if (is_url(str) == true) {
        this->m_client.key.import_file(str);
    } else {
        data = str.toLatin1();
        this->m_client.key.import_pem(data);
    }

    this->m_server_pin = settings.value("server-hash").toByteArray();
    this->m_server_pin_algo = settings.value("server-hash-algo").toInt();

    ret = CryptData::decodeProfileSecret(m_credential_id, this->m_server_gateway,
        QStringLiteral("token-str"),
        settings.value("token-str").toByteArray(),
        this->m_token_string);
    if (ret == false) {
        m_last_err = QStringLiteral("не удалось расшифровать сохранённый одноразовый "
            "секрет (секрет привязан к другому компьютеру или пользователю Windows)");
        rval = -1;
    }

    this->m_token_type = settings.value("token-type").toInt();

    this->m_neoroute_pin = settings.value("neoroute-pin").toString();

    m_protocol_name = settings.value("protocol-name").toString();

    m_interface_name = settings.value("interface-name").toString();
    m_vpnc_script_filename = settings.value("vpnc-script").toString();

    m_log_level = settings.value("log-level", -1).toInt();

    settings.endGroup();
    return rval;
}

int StoredServer::save()
{
    if (this->m_label.isEmpty()) {
        this->m_last_err = QStringLiteral("не задано имя профиля");
        return -1;
    }

    std::lock_guard<std::mutex> lock(profileWriteMutex);
    OcSettings settings;
    settings.beginGroup(PREFIX + this->m_label);

    if (m_credential_id.isEmpty())
        m_credential_id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    settings.setValue("neoroute-id", this->m_credential_id);
    settings.setValue("server", this->m_server_gateway);
    settings.setValue("batch", this->m_batch_mode);
    settings.setValue("split-mode", this->m_split_mode);
    settings.setValue("split-nets", this->m_split_nets);
    settings.setValue("split-domains", this->m_split_domains);
    settings.setValue("split-watch-dns", this->m_split_watch_dns);
    settings.setValue("split-list-urls", this->m_split_list_urls);
    settings.setValue("split-lists-auto", this->m_split_lists_auto);
    settings.setValue("split-learned-ips", this->m_split_learned_ips);
    settings.setValue("proxy", this->m_proxy);
    settings.setValue("disable-udp", this->m_disable_udp);
    settings.setValue("minimize-on-connect", this->m_minimize_on_connect);
    settings.setValue("reconnect-timeout", this->m_reconnect_timeout);
    settings.setValue("dtls_attempt_period", this->m_dtls_attempt_period);
    settings.setValue("username", this->m_username);

    /* Пустое значение означает «пользователь очистил»: запись удаляется,
     * иначе стёртый пароль или ключ остался бы в профиле. */
    if (this->m_password.isEmpty()) {
        settings.remove("password");
    } else {
        QByteArray encoded;
        if (!CryptData::encode(CryptData::profileContext(m_credential_id, m_server_gateway,
                QStringLiteral("password")), this->m_password, encoded)) {
            settings.endGroup();
            this->m_last_err = QStringLiteral("не удалось зашифровать пароль средствами Windows");
            return -1;
        }
        settings.setValue("password", encoded);
    }

    if (this->m_groupname.isEmpty()) {
        settings.remove("groupname");
    } else {
        settings.setValue("groupname", this->m_groupname);
    }

    /* Пустая память сертификата/ключа означает очистку: запись удаляем.
     * Буфер всегда чистим сами: экспорт без данных может его не тронуть. */
    QByteArray data;
    data.clear();
    if (this->m_ca_cert.data_export(data) == 0 && !data.isEmpty()) {
        settings.setValue("ca-cert", QString::fromUtf8(data));
    } else {
        settings.remove("ca-cert");
    }

    data.clear();
    if (this->m_client.cert_export(data) == 0 && !data.isEmpty()) {
        settings.setValue("client-cert", QString::fromUtf8(data));
    } else {
        settings.remove("client-cert");
    }

    data.clear();
    if (this->m_client.key_export(data) == 0 && !data.isEmpty()) {
        QByteArray encoded;
        if (!CryptData::encode(CryptData::profileContext(m_credential_id, m_server_gateway,
                QStringLiteral("client-key")), QString::fromLatin1(data), encoded)) {
            settings.endGroup();
            this->m_last_err = QStringLiteral("не удалось зашифровать клиентский ключ средствами Windows");
            return -1;
        }
        settings.setValue("client-key", encoded);
    } else {
        settings.remove("client-key");
    }

    settings.setValue("server-hash", this->m_server_pin);
    settings.setValue("server-hash-algo", this->m_server_pin_algo);

    if (this->m_token_string.isEmpty()) {
        settings.remove("token-str");
        settings.setValue("token-type", this->m_token_type);
    } else {
        QByteArray encoded;
        if (!CryptData::encode(CryptData::profileContext(m_credential_id, m_server_gateway,
                QStringLiteral("token-str")), this->m_token_string, encoded)) {
            settings.endGroup();
            this->m_last_err = QStringLiteral("не удалось зашифровать одноразовый пароль средствами Windows");
            return -1;
        }
        settings.setValue("token-str", encoded);
        settings.setValue("token-type", this->m_token_type);
    }

    if (this->m_neoroute_pin.isEmpty())
        settings.remove("neoroute-pin");
    else
        settings.setValue("neoroute-pin", this->m_neoroute_pin);
    settings.setValue("protocol-name", this->m_protocol_name);
    settings.setValue("interface-name", this->m_interface_name);
    settings.setValue("vpnc-script", this->m_vpnc_script_filename);
    if (this->m_log_level == -1)
        settings.remove("log-level");
    else
        settings.setValue("log-level", this->m_log_level);

    settings.sync();
    const QSettings::Status status = settings.status();
    settings.endGroup();

    if (status != QSettings::NoError) {
        this->m_last_err = QStringLiteral("не удалось записать профиль в реестр");
        return -1;
    }
    this->m_last_err.clear();
    return 0;
}

/* Запись только пароля: не создаёт профиль заново и не трогает остальные поля.
 * Вызывается после успешного входа, если пользователь выбрал «Запоминать пароль». */
int StoredServer::saveAuthentication(const QString& password)
{
    if (this->m_label.isEmpty()) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(profileWriteMutex);
    OcSettings settings;
    const QString group = PREFIX + this->m_label;
    if (!settings.childGroups().contains(group)) {
        this->m_last_err = QStringLiteral("профиль удалён, пароль не сохранён");
        return -1;
    }
    settings.beginGroup(group);
    if (m_credential_id.isEmpty()) {
        m_credential_id = settings.value(QStringLiteral("neoroute-id")).toString();
        if (m_credential_id.isEmpty()) {
            m_credential_id = QUuid::createUuid().toString(QUuid::WithoutBraces);
            settings.setValue(QStringLiteral("neoroute-id"), m_credential_id);
        }
    }
    if (password.isEmpty()) {
        settings.remove("password");
    } else {
        QByteArray encoded;
        if (!CryptData::encode(CryptData::profileContext(m_credential_id, m_server_gateway,
                QStringLiteral("password")), password, encoded)) {
            settings.endGroup();
            this->m_last_err = QStringLiteral("не удалось зашифровать пароль средствами Windows");
            return -1;
        }
        settings.setValue("password", encoded);
    }
    settings.sync();
    const QSettings::Status status = settings.status();
    settings.endGroup();
    if (status != QSettings::NoError) {
        this->m_last_err = QStringLiteral("не удалось записать пароль в реестр");
        return -1;
    }
    return 0;
}

/* Счётчик одноразовых паролей обновляется только если сохранённое значение
 * всё ещё совпадает с ожидаемым: иначе параллельная правка профиля затрётся. */
int StoredServer::saveTokenCounter(const QString& expected, const QString& updated)
{
    if (this->m_label.isEmpty()) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(profileWriteMutex);
    OcSettings settings;
    const QString group = PREFIX + this->m_label;
    if (!settings.childGroups().contains(group)) {
        return -1;
    }
    settings.beginGroup(group);
    QString stored;
    if (!CryptData::decodeProfileSecret(m_credential_id, m_server_gateway,
            QStringLiteral("token-str"), settings.value("token-str").toByteArray(), stored)
        || stored != expected) {
        settings.endGroup();
        return 1;
    }
    QByteArray encoded;
    if (!CryptData::encode(CryptData::profileContext(m_credential_id, m_server_gateway,
            QStringLiteral("token-str")), updated, encoded)) {
        settings.endGroup();
        this->m_last_err = QStringLiteral("не удалось зашифровать одноразовый пароль");
        return -1;
    }
    settings.setValue("token-str", encoded);
    settings.setValue("token-type", this->m_token_type);
    settings.sync();
    settings.endGroup();
    return 0;
}

/* Узкая запись выученных адресов: не перезаписывает правила и не создаёт профиль. */
int StoredServer::saveLearnedIps()
{
    if (this->m_label.isEmpty()) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(profileWriteMutex);
    OcSettings settings;
    const QString group = PREFIX + this->m_label;
    if (!settings.childGroups().contains(group)) {
        return -1;
    }
    settings.setValue(group + QStringLiteral("/split-learned-ips"), this->m_split_learned_ips);
    settings.sync();
    return settings.status() == QSettings::NoError ? 0 : -1;
}

const QString& StoredServer::get_neoroute_pin() const
{
    return this->m_neoroute_pin;
}

void StoredServer::set_neoroute_pin(const QString& pin)
{
    this->m_neoroute_pin = pin;
}

bool StoredServer::has_client_credentials() const
{
    QByteArray cert;
    QByteArray key;
    KeyPair& self = const_cast<KeyPair&>(this->m_client);
    return self.cert_export(cert) == 0 && !cert.isEmpty()
        && self.key_export(key) == 0 && !key.isEmpty();
}

bool StoredServer::has_ca_cert() const
{
    QByteArray data;
    return const_cast<Cert&>(this->m_ca_cert).data_export(data) == 0 && !data.isEmpty();
}

const QString& StoredServer::get_username() const
{
    return this->m_username;
}

const QString& StoredServer::get_password() const
{
    return this->m_password;
}

const QString& StoredServer::get_groupname() const
{
    return this->m_groupname;
}

const QString& StoredServer::get_server_gateway() const
{
    return this->m_server_gateway;
}

const QString& StoredServer::get_label() const
{
    return this->m_label;
}

void StoredServer::set_username(const QString& username)
{
    this->m_username = username;
}

void StoredServer::set_password(const QString& password)
{
    this->m_password = password;
}

void StoredServer::set_groupname(const QString& groupname)
{
    this->m_groupname = groupname;
}

void StoredServer::set_server_gateway(const QString& server_gateway)
{
    this->m_server_gateway = server_gateway;
}

void StoredServer::set_label(const QString& label)
{
    this->m_label = label;
}

void StoredServer::set_disable_udp(bool v)
{
    this->m_disable_udp = v;
}

bool StoredServer::get_disable_udp() const
{
    return this->m_disable_udp;
}

QString StoredServer::get_client_cert_pin()
{
    return m_client.cert.cert_pin();
}

QString StoredServer::get_ca_cert_pin()
{
    return m_ca_cert.cert_pin();
}

void StoredServer::set_window(QWidget* w)
{
    m_client.set_window(w);
}

void StoredServer::set_batch_mode(const bool mode)
{
    this->m_batch_mode = mode;
}

bool StoredServer::get_batch_mode() const
{
    return this->m_batch_mode;
}

bool StoredServer::get_minimize() const
{
    return this->m_minimize_on_connect;
}

bool StoredServer::get_proxy() const
{
    return this->m_proxy;
}

bool StoredServer::client_is_complete() const
{
    return m_client.is_complete();
}

void StoredServer::set_minimize(const bool t)
{
    this->m_minimize_on_connect = t;
}

void StoredServer::set_proxy(const bool t)
{
    this->m_proxy = t;
}

int StoredServer::get_reconnect_timeout() const
{
    return m_reconnect_timeout;
}

void StoredServer::set_reconnect_timeout(const int timeout)
{
    m_reconnect_timeout = timeout;
}

int StoredServer::get_dtls_reconnect_timeout() const
{
    return m_dtls_attempt_period;
}

void StoredServer::set_dtls_reconnect_timeout(const int timeout)
{
    m_dtls_attempt_period = timeout;
}

QString StoredServer::get_token_str()
{
    return this->m_token_string;
}

void StoredServer::set_token_str(const QString& str)
{
    this->m_token_string = str;
}

int StoredServer::get_token_type()
{
    return this->m_token_type;
}

void StoredServer::set_token_type(const int type)
{
    this->m_token_type = type;
}

const QString& StoredServer::get_protocol_name() const
{
    return m_protocol_name;
}

void StoredServer::set_protocol_name(const QString name)
{
    m_protocol_name = name;
}

void StoredServer::set_server_pin(const unsigned algo, const QByteArray& hash)
{
    this->m_server_pin_algo = algo;
    if (algo != GNUTLS_DIG_SHA256) {
        throw std::runtime_error("sha256 is the expected certificate algorithm pin");
    }
    this->m_server_pin = hash;
}

unsigned StoredServer::get_server_pin(QByteArray& hash) const
{
    hash = this->m_server_pin;
    return this->m_server_pin_algo;
}

const QString& StoredServer::get_interface_name() const
{
    return this->m_interface_name;
}

void StoredServer::set_interface_name(const QString& interface_name)
{
    this->m_interface_name = interface_name;
}

const QString& StoredServer::get_vpnc_script_filename() const
{
    return this->m_vpnc_script_filename;
}

void StoredServer::set_vpnc_script_filename(const QString& vpnc_script_filename)
{
    this->m_vpnc_script_filename = vpnc_script_filename;
}

int StoredServer::get_log_level()
{
    return this->m_log_level;
}

void StoredServer::set_log_level(const int log_level)
{
    this->m_log_level = log_level;
}

int StoredServer::get_split_mode() const
{
    return this->m_split_mode;
}

void StoredServer::set_split_mode(const int mode)
{
    this->m_split_mode = mode;
}

QString StoredServer::get_split_nets() const
{
    return this->m_split_nets;
}

void StoredServer::set_split_nets(const QString& nets)
{
    this->m_split_nets = nets;
}

QString StoredServer::get_split_domains() const
{
    return this->m_split_domains;
}

void StoredServer::set_split_domains(const QString& domains)
{
    this->m_split_domains = domains;
}

bool StoredServer::get_split_watch_dns() const
{
    return this->m_split_watch_dns;
}

void StoredServer::set_split_watch_dns(const bool watch)
{
    this->m_split_watch_dns = watch;
}

QString StoredServer::get_split_list_urls() const
{
    return this->m_split_list_urls;
}

void StoredServer::set_split_list_urls(const QString& urls)
{
    this->m_split_list_urls = urls;
}

bool StoredServer::get_split_lists_auto() const
{
    return this->m_split_lists_auto;
}

void StoredServer::set_split_lists_auto(const bool autoRefresh)
{
    this->m_split_lists_auto = autoRefresh;
}

QString StoredServer::get_split_learned_ips() const
{
    return this->m_split_learned_ips;
}

void StoredServer::set_split_learned_ips(const QString& ips)
{
    this->m_split_learned_ips = ips;
}
