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

#include "vpninfo.h"
#include "translate.h"
#include "config.h"
#include "dialog/MyCertMsgBox.h"
#include "dialog/MyInputDialog.h"
#include "dialog/MyMsgBox.h"
#include "dialog/mainwindow.h"
#include "gtdb.h"
#include "logger.h"
#include "server_storage.h"

#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryFile>
#include <QSslConfiguration>
#include <QSslCertificate>
#include <QHostAddress>
#include <QRegularExpression>
#include <QUrl>

#include <cstdarg>
#include <cstdio>

static int last_form_empty;

static void stats_vfn(void* privdata, const struct oc_stats* stats)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    const char* cipher;
    QString dtls;

    cipher = openconnect_get_dtls_cipher(vpn->vpninfo);
    if (cipher != nullptr) {
        dtls = QLatin1String(cipher);
    }

    vpn->m->updateStats(stats, dtls);
}

// privdata is set by the caller to be of type VpnInfo
// Access as: VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
static void progress_vfn(void* privdata, int level, const char* fmt, ...)
{
    char buf[512];
    size_t len;
    va_list args;

    /* don't spam */
    if (level == PRG_TRACE)
        return;

    buf[0] = 0;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n')
        buf[len - 1] = 0;
    Logger::instance().addMessage(buf);
}

// Secondary challenges may reuse the gateway's generic "password" field.
static bool reusablePasswordField(const oc_form_opt* opt, const oc_auth_form* form)
{
    // Fail closed on numeric, secondary-auth and unknown option flags.
    if (!opt->name || opt->flags != 0
        || (strcasecmp(opt->name, "password") && strcasecmp(opt->name, "credential")))
        return false;
    static const QRegularExpression challenge(
        QStringLiteral(R"(\b(?:[th]?otp|mfa|2fa|pin|token|passcode|sms)\b|one[- ]?time|verification code|одноразов|код подтверждения)"),
        QRegularExpression::CaseInsensitiveOption);
    return !challenge.match(QString::fromUtf8(opt->label)).hasMatch()
        && !challenge.match(QString::fromUtf8(form->message)).hasMatch();
}

static int process_auth_form(void* privdata, struct oc_auth_form* form)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);
    bool ok;
    QString text;
    struct oc_form_opt* opt;
    QStringList gitems;
    QStringList ditems;
    int i, idx;

    if (form->banner) {
        Logger::instance().addMessage(QLatin1String(form->banner));
    }

    if (form->message) {
        Logger::instance().addMessage(QLatin1String(form->message));
    }

    const bool rejected = form->error && *form->error;
    if (rejected) {
        vpn->pending_password.clear();
        Logger::instance().addMessage(QLatin1String(form->error));
    }

    int empty = 1;
    if (form->authgroup_opt) {
        struct oc_form_opt_select* select_opt = form->authgroup_opt;

        for (i = 0; i < select_opt->nr_choices; i++) {
            ditems << select_opt->choices[i]->label;
            gitems << select_opt->choices[i]->name;
        }

        if (select_opt->nr_choices == 1) {
            openconnect_set_option_value(&select_opt->form,
                select_opt->choices[0]->name);
        } else if (gitems.contains(vpn->ss->get_groupname())) {
            openconnect_set_option_value(&select_opt->form,
                vpn->ss->get_groupname().toLatin1().data());
        } else {
            {
                MyInputDialog dialog(vpn->m,
                    QStringLiteral("Выбор группы"),
                    QLatin1String(select_opt->form.label),
                    ditems);
                dialog.show();
                ok = dialog.result(text);
            }

            if (!ok)
                goto fail;

            idx = ditems.indexOf(text);
            if (idx == -1)
                goto fail;

            openconnect_set_option_value(&select_opt->form,
                select_opt->choices[idx]->name);
            text = QLatin1String(select_opt->choices[idx]->name);

            Logger::instance().addMessage(QLatin1String("Saving group: ") + text);
            vpn->ss->set_groupname(text);
        }

        if (vpn->authgroup_set == 0) {
            vpn->authgroup_set = 1;
            return OC_FORM_RESULT_NEWGROUP;
        }
    }

    for (opt = form->opts; opt; opt = opt->next) {
        text.clear();
        if (opt->flags & OC_FORM_OPT_IGNORE)
            continue;

        if (opt->type == OC_FORM_OPT_SELECT) {
            QStringList items;
            struct oc_form_opt_select* select_opt = reinterpret_cast<oc_form_opt_select*>(opt);

            Logger::instance().addMessage(QString::fromUtf8("Select form: ") + QString::fromUtf8(opt->name));

            if (select_opt == form->authgroup_opt) {
                continue;
            }

            for (i = 0; i < select_opt->nr_choices; i++) {
                items << select_opt->choices[i]->label;
            }

            {
                MyInputDialog dialog(vpn->m,
                    QStringLiteral("Выбор формы"),
                    QString::fromUtf8(opt->label), items);

                dialog.set_banner(QString::fromUtf8(form->banner), QString::fromUtf8(form->message));
                dialog.show();
                ok = dialog.result(text);
            }

            if (!ok)
                goto fail;

            idx = ditems.indexOf(text);
            if (idx == -1)
                goto fail;

            openconnect_set_option_value(opt, select_opt->choices[idx]->name);
            empty = 0;
        } else if (opt->type == OC_FORM_OPT_TEXT) {
            Logger::instance().addMessage(QString::fromUtf8("Text form: ") + QString::fromUtf8(opt->name));

            if (!rejected && vpn->form_attempt == 0
                && vpn->ss->get_username().isEmpty() == false
                && strcasecmp(opt->name, "username") == 0) {
                openconnect_set_option_value(opt,
                    vpn->ss->get_username().toUtf8().data());
                ++vpn->form_attempt;
                empty = 0;
                continue;
            }

            do {
                MyInputDialog dialog(vpn->m,
                    QStringLiteral("Ввод имени пользователя"),
                    QString::fromUtf8(opt->label),
                    QLineEdit::Normal);

                dialog.set_banner(QString::fromUtf8(form->banner), QString::fromUtf8(form->message));
                dialog.show();
                ok = dialog.result(text);

                if (!ok)
                    goto fail;
            } while (text.isEmpty());

            if (strcasecmp(opt->name, "username") == 0) {
                vpn->ss->set_username(text);
                vpn->pending_username = text;
            }

            openconnect_set_option_value(opt, text.toUtf8().data());
            vpn->form_attempt++;
            empty = 0;
        } else if (opt->type == OC_FORM_OPT_PASSWORD) {
            Logger::instance().addMessage(QString::fromUtf8("Password form: ") + QString::fromUtf8(opt->name));

            /* Ревью: при входе по клиентскому сертификату сохранённый пароль
             * не подставляется — сертификат заменяет пароль. */
            const bool reusable = vpn->ss->get_batch_mode() && reusablePasswordField(opt, form);
            const bool suppressRemembered = vpn->ss->has_client_credentials();
            if (suppressRemembered && vpn->form_pass_attempt == 0
                && vpn->ss->get_password().isEmpty() == false) {
                Logger::instance().addMessage(QString::fromUtf8(
                    "Сохранённый пароль не используется: вход по клиентскому сертификату"));
            }
            if (reusable && !rejected && vpn->form_pass_attempt == 0
                && suppressRemembered == false
                && !vpn->ss->get_password().isEmpty()) {
                openconnect_set_option_value(opt,
                    vpn->ss->get_password().toUtf8().data());
                ++vpn->form_pass_attempt;
                empty = 0;
                continue;
            }

            MyInputDialog dialog(vpn->m,
                QStringLiteral("Ввод пароля"),
                QString::fromUtf8(opt->label),
                QLineEdit::Password);

            dialog.set_banner(QString::fromUtf8(form->banner), QString::fromUtf8(form->message));
            dialog.show();
            ok = dialog.result(text);

            if (!ok)
                goto fail;

            if (reusable) {
                /* Запоминаем только в памяти: в профиль пароль попадёт лишь после
                 * успешного входа и только при включённом «Запоминать пароль». */
                vpn->pending_password = text;
                vpn->password_set = 1;
            }
            openconnect_set_option_value(opt, text.toUtf8().data());
            vpn->form_pass_attempt++;
            empty = 0;
        } else {
            Logger::instance().addMessage(QLatin1String("unknown type ") + QString::number((int)opt->type));
        }
    }

    /* prevent infinite loops if the authgroup requires certificate auth only */
    if (last_form_empty && empty) {
        return OC_FORM_RESULT_CANCELLED;
    }
    last_form_empty = empty;

    return OC_FORM_RESULT_OK;
fail:
    return OC_FORM_RESULT_CANCELLED;
}

// OpenConnect calls this only when ordinary PKI validation failed.
// A pinned profile deliberately supplies no trust anchors, so every new TLS
// peer must pass this check before authentication data can be sent.
static int validate_peer_cert(void* privdata, const char* reason)
{
    auto* vpn = static_cast<VpnInfo*>(privdata);
    const char* hash = openconnect_get_peer_cert_hash(vpn->vpninfo);
    const QString presented = hash ? QString::fromUtf8(hash) : QString();
    const QString expected = vpn->ss->get_neoroute_pin();
    const QString host = QString::fromUtf8(openconnect_get_dnsname(vpn->vpninfo));
    const bool bound = !host.isEmpty() && host.compare(vpn->mUrl.host(), Qt::CaseInsensitive) == 0
        && openconnect_get_port(vpn->vpninfo) == vpn->mUrl.port(443);
    if (bound && !expected.isEmpty()
        && openconnect_check_peer_cert_hash(vpn->vpninfo, expected.toUtf8().constData()) == 0) {
        Logger::instance().addMessage(T("VPN-шлюз проверен по закреплённому ключу."));
        return 0;
    }
    // Never suggest replacing a configured pin or trusting the destination of a redirect.
    vpn->rejected_cert_hash = bound && expected.isEmpty() ? presented : QString();
    vpn->certificate_rejected = true;
    vpn->last_err = !expected.isEmpty() ? T("VPN-шлюз не прошёл проверку закреплённого ключа.")
        : T("Сертификат сервера не подтверждён (%1). Соединение отклонено.")
            .arg(reason ? QString::fromUtf8(reason) : T("без указания причины"));
    Logger::instance().addMessage(vpn->last_err);
    return -1;
}
static int lock_token_vfn(void* privdata)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);

    openconnect_set_token_mode(vpn->vpninfo,
        (oc_token_mode_t)vpn->ss->get_token_type(),
        vpn->ss->get_token_str().toLatin1().data());

    return 0;
}

static int unlock_token_vfn(void* privdata, const char* newtok)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);

    if (!newtok || vpn->ss->saveTokenCounter(vpn->ss->get_token_str(), QString::fromUtf8(newtok)) != 0) {
        vpn->last_err = T("Не удалось безопасно сохранить счётчик HOTP.");
        Logger::instance().addMessage(vpn->last_err);
        return -EIO;
    }
    vpn->ss->set_token_str(QString::fromUtf8(newtok));
    return 0;
}

static void setup_tun_vfn(void* privdata)
{
    VpnInfo* vpn = static_cast<VpnInfo*>(privdata);

    QByteArray vpncScriptFullPath;
    QByteArray  interface_name;
    const char * ifname = NULL;

#ifdef _WIN32
    vpncScriptFullPath = vpn->routeScriptPath.toUtf8();
    if (vpncScriptFullPath.isEmpty()) {
        vpn->last_err = T("Не подготовлена конфигурация маршрутизации VPN.");
        vpn->routeSetupFailed = true;
        const char cmd = OC_CMD_CANCEL;
        send(vpn->get_cmd_fd(), &cmd, 1, 0);
        return;
    }
#else
    if (! vpn->ss->get_vpnc_script_filename().isEmpty())
        vpncScriptFullPath = vpn->ss->get_vpnc_script_filename().toUtf8();
    else {
        if (!QDir::isAbsolutePath(DEFAULT_VPNC_SCRIPT)) {
            vpncScriptFullPath.append(QCoreApplication::applicationDirPath().toUtf8());
            vpncScriptFullPath.append(QString(QDir::separator()).toUtf8());
        }
        vpncScriptFullPath.append(DEFAULT_VPNC_SCRIPT); // usually ASCII
    }
#endif

    if (! vpn->ss->get_interface_name().isEmpty()) {
        interface_name = vpn->ss->get_interface_name().toUtf8();
        ifname = interface_name.constData();
    }
#ifdef _WIN32
#if ! (OPENCONNECT_API_VERSION_MAJOR == 5 && OPENCONNECT_API_VERSION_MINOR == 9)
#error "This probably has been fixed in openconnect in API version >= 5.9 and this workaround is not required anymore."
#endif
    else {
        //generate a "unique" interface name if no interface name was specified.
        //Normally libopenconnect will use the server name as interface name to force
        //switching to wintun on windows.
        //But, if TAP or openvpn's wintun adapters are already present on the system
        //and no interface name is specified, these are used instead.
        //So, use this "unique" interface name as a workaround to force wintun from openconnect.
        //See openconnect-gui#357 (comment 1758999655) and openconnect#699
        interface_name = vpn->generateUniqueInterfaceName();
        ifname = interface_name.constData();

        Logger::instance().addMessage(T("Using generated interface name %1").arg(QString::fromUtf8(interface_name)));
    }
#endif

    int ret = openconnect_setup_tun_device(vpn->vpninfo, vpncScriptFullPath.constData(), ifname);
    if (ret != 0) {
        vpn->last_err = T("Не удалось создать туннельный интерфейс (%1).").arg(ret);
        Logger::instance().addMessage(vpn->last_err);
        vpn->routeSetupFailed = true;
        return;
    }
#if defined(_WIN32) || defined(__APPLE__)
    QFile context(vpn->routeContextPath);
    QJsonObject data;
    if (context.open(QIODevice::ReadOnly)) data = QJsonDocument::fromJson(context.readAll()).object();
    /* macOS не даёт числового ifIndex для utun: скрипт пишет имя интерфейса
     * ("utunN") в то же поле — принимаем строку либо положительное число. */
    const QJsonValue tunnelIf = data.value(QStringLiteral("tunnelIfIndex"));
    const bool tunnelIfOk = tunnelIf.isString()
        ? !tunnelIf.toString().trimmed().isEmpty()
        : tunnelIf.toInt() > 0;
    if (QFileInfo::exists(QDir(QFileInfo(vpn->routeContextPath).absolutePath()).filePath(QStringLiteral("cancel")))
        || data.value(QStringLiteral("version")).toInt() != 1
        || data.value(QStringLiteral("sessionId")).toString() != vpn->routeSessionId
        || data.value(QStringLiteral("mode")).toString() != vpn->routeMode
        || !tunnelIfOk) {
        QFile cancel(QDir(QFileInfo(vpn->routeContextPath).absolutePath()).filePath(QStringLiteral("cancel")));
        cancel.open(QIODevice::WriteOnly | QIODevice::NewOnly);
        vpn->last_err = T("Маршруты VPN не подтверждены. Соединение остановлено; проверьте журнал.");
        vpn->routeSetupFailed = true;
        vpn->logVpncScriptOutput();
        const char cmd = OC_CMD_CANCEL;
        send(vpn->get_cmd_fd(), &cmd, 1, 0);
        return;
    }
#endif
    vpn->tunnel_ready = true;
    vpn->notify_connected();
    vpn->logVpncScriptOutput();
}

static inline int set_sock_block(int fd)
{
#ifdef _WIN32
    unsigned long mode = 0;
    return ioctlsocket(fd, FIONBIO, &mode);
#else
    return fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
#endif
}

VpnInfo::VpnInfo(QString name, StoredServer* ss, MainWindow* m)
{
    this->vpninfo = openconnect_vpninfo_new(name.toLatin1().data(), validate_peer_cert, nullptr,
        process_auth_form, progress_vfn, this);
    if (this->vpninfo == nullptr) {
        throw std::runtime_error("initial setup fails");
    }

    //get loglevel preference from profile
    int loglevel = ss->get_log_level();

    if (loglevel == -1) {
        //-1 means use application default
        loglevel = m->get_log_level();
    }

    openconnect_set_loglevel(vpninfo, loglevel);

    this->cmd_fd = openconnect_setup_cmd_pipe(vpninfo);
    if (this->cmd_fd == INVALID_SOCKET) {
        Logger::instance().addMessage(T("invalid socket"));
        throw std::runtime_error("pipe setup fails");
    }
    set_sock_block(this->cmd_fd);

    this->last_err = "";
    this->ss = ss;
    this->m = m;
    authgroup_set = 0;
    password_set = 0;
    form_attempt = 0;
    form_pass_attempt = 0;
    openconnect_set_stats_handler(this->vpninfo, stats_vfn);
    if (ss->get_token_str().isEmpty() == false) {
        if (ss->get_token_type() == OC_TOKEN_MODE_HOTP)
            openconnect_set_token_callbacks(this->vpninfo, this, lock_token_vfn, unlock_token_vfn);
        openconnect_set_token_mode(this->vpninfo,
            (oc_token_mode_t)ss->get_token_type(),
            ss->get_token_str().toLatin1().data());
    }

    /* Пустой протокол в профиле приводил к «Unknown protocol:» и лишнему
     * кругу авторизации — по умолчанию считаем anyconnect. */
    const QString protocol = ss->get_protocol_name().isEmpty()
        ? QStringLiteral("anyconnect") : ss->get_protocol_name();
    openconnect_set_protocol(vpninfo, protocol.toLatin1().data());

    openconnect_set_setup_tun_handler(vpninfo, setup_tun_vfn);
}

VpnInfo::~VpnInfo()
{
    if (vpninfo != nullptr) {
        openconnect_vpninfo_free(vpninfo);
    }

    delete ss;
}

bool VpnInfo::setUrl(const QUrl& url)
{
    mUrl = url;
    if (mUrl.scheme().isEmpty()) mUrl.setScheme(QStringLiteral("https"));
    return mUrl.isValid() && !mUrl.host().isEmpty() && mUrl.scheme() == QStringLiteral("https")
        && mUrl.userInfo().isEmpty() && !mUrl.hasFragment()
        && openconnect_parse_url(vpninfo, mUrl.toEncoded().constData()) == 0;
}

int VpnInfo::connect()
{
    int ret;
    QString cert_file, key_file;
    QString ca_file;
    //disable DTLS early on if specified on profile
    if (this->ss->get_disable_udp() == true) {
        ret = openconnect_disable_dtls(vpninfo);
        if (ret != 0) {
            this->last_err = T("Error disabling DTLS (%1)").arg(ret);
            return ret;
        }
    }

    cert_file = ss->get_cert_file();
    ca_file = ss->get_ca_cert_file();
    key_file = ss->get_key_file();

    // With a pin, no CA may satisfy the library's ordinary verification path.
    // With an explicit profile CA, leave that trust scope unchanged.
    const bool pinned = !ss->get_neoroute_pin().isEmpty();

#ifdef _WIN32
    if (!pinned && ca_file.isEmpty()) {
        QByteArray pem;
        for (const auto& cert : QSslConfiguration::systemCaCertificates()) pem += cert.toPem();
        QFile bundled(QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("ca-bundle.pem")));
        if (bundled.open(QIODevice::ReadOnly)) pem += bundled.readAll();
        trustFile = std::make_unique<QTemporaryFile>();
        if (pem.isEmpty() || !trustFile->open() || trustFile->write(pem) != pem.size() || !trustFile->flush()) {
            last_err = T("Не удалось подготовить доверенные корневые сертификаты Windows.");
            return -EIO;
        }
        ca_file = trustFile->fileName();
        trustFile->close();
    }
#endif

    if (key_file.isEmpty() == true)
        key_file = cert_file;

    if (cert_file.isEmpty() != true) {
        openconnect_set_client_cert(vpninfo, cert_file.toLatin1().data(),
            key_file.toLatin1().data());
    }

    openconnect_set_system_trust(vpninfo, !pinned && ca_file.isEmpty());
    if (!pinned && !ca_file.isEmpty()) {
        const int rc = openconnect_set_cafile(vpninfo, ca_file.toUtf8().constData());
        if (rc != 0) {
            last_err = T("Не удалось передать хранилище сертификатов в OpenConnect (%1).").arg(rc);
            return rc;
        }
    }

    ret = openconnect_obtain_cookie(vpninfo);
    if (ret != 0) {
        if (this->certificate_rejected) {
            this->last_err = T("Сервер не прошёл проверку подлинности.");
        } else if (form_attempt == 0 && form_pass_attempt == 0) {
            this->transient_failure = true;
            this->last_err = T("Не удалось связаться с сервером VPN (%1).").arg(ret);
        } else {
            this->last_err = T("Не удалось получить данные авторизации (%1).").arg(ret);
        }
        return ret;
    }

    ret = openconnect_make_cstp_connection(vpninfo);
    if (ret != 0) {
        this->last_err = T("Не удалось установить канал CSTP (%1).").arg(ret);
        this->transient_failure = form_pass_attempt == 0 && !this->certificate_rejected;
        return ret;
    }

    /* Вход выполнен: только теперь можно записать пароль в профиль. */
    if (ss->get_batch_mode()) {
        if (!pending_password.isEmpty() && ss->saveAuthentication(pending_password) != 0)
            Logger::instance().addMessage(T("Не удалось сохранить пароль: %1").arg(ss->m_last_err));
        if (!pending_username.isEmpty() && ss->saveUsername(pending_username) != 0)
            Logger::instance().addMessage(T("Не удалось сохранить имя пользователя: %1").arg(ss->m_last_err));
    }
    pending_password.clear();
    pending_username.clear();

    if (this->ss->get_disable_udp() != true) {
        ret = openconnect_setup_dtls(vpninfo, ss->get_dtls_reconnect_timeout());

        if (ret != 0) {
            this->last_err = T("Error setting up DTLS (%1)").arg(ret);

            //FIXME: this call we possibly fail since CSTP is already connected, but will try it anyway and fail if we can't
            //we don't have any other way in the openconnect library to disable it at this stage
            ret = openconnect_disable_dtls(vpninfo);

            if (ret != 0) {
                this->last_err += T(". Cannot disable it (%1)").arg(ret);
            }

            return ret;
        }
    }

    return 0;
}

void VpnInfo::mainloop()
{
    while (true) {
        int ret = openconnect_mainloop(vpninfo,
            ss->get_reconnect_timeout(),
            RECONNECT_INTERVAL_MIN);
        if (ret != 0) {
            if (!routeSetupFailed && !certificate_rejected) this->last_err = T("Отключено");
            logVpncScriptOutput();
            break;
        }
    }
}

void VpnInfo::notify_connected()
{
    QString dns;
    QString ip;
    QString ip6;
    QString cstp;
    QString dtls;
    this->get_info(dns, ip, ip6);
    this->get_cipher_info(cstp, dtls);
    if (this->m != nullptr) {
        this->m->vpn_status_changed(STATUS_CONNECTED, dns, ip, ip6, cstp, dtls);
    }
}

void VpnInfo::get_info(QString& dns, QString& ip, QString& ip6)
{
    const struct oc_ip_info* info;
    int ret = openconnect_get_ip_info(this->vpninfo, &info, nullptr, nullptr);
    if (ret == 0) {
        if (info->addr) {
            ip = info->addr;
            if (info->netmask) {
                ip += "/";
                ip += info->netmask;
            }
        }
        if (info->addr6) {
            ip6 = info->addr6;
            if (info->netmask6) {
                ip6 += "/";
                ip6 += info->netmask6;
            }
        }

        dns = info->dns[0];
        if (info->dns[1]) {
            dns += ", ";
            dns += info->dns[1];
        }
        if (info->dns[2]) {
            dns += " ";
            dns += info->dns[2];
        }
    }
    return;
}

void VpnInfo::get_cipher_info(QString& cstp, QString& dtls)
{
    const char* cipher = openconnect_get_cstp_cipher(this->vpninfo);
    if (cipher != nullptr) {
        cstp = QLatin1String(cipher);
    }
    cipher = openconnect_get_dtls_cipher(this->vpninfo);
    if (cipher != nullptr) {
        dtls = QLatin1String(cipher);
    }
}

SOCKET VpnInfo::get_cmd_fd() const
{
    return cmd_fd;
}

void VpnInfo::reset_vpn()
{
    openconnect_reset_ssl(vpninfo);
    pending_password.clear();
    pending_username.clear();
    form_pass_attempt = 0;
    password_set = 0;
    authgroup_set = 0;
    form_attempt = 0;
}

bool VpnInfo::get_minimize() const
{
    return ss->get_minimize();
}

void VpnInfo::logVpncScriptOutput()
{
    /* now read %temp%\\vpnc.log and post it to our log */
    QString tfile = routeLogPath;
#ifndef _WIN32
    tfile = QDir::temp().filePath(QStringLiteral("vpnc.log"));
#endif
    if (tfile.isEmpty()) return;
    QFile file(tfile);
    if (file.open(QIODevice::ReadOnly) == true) {
        QTextStream in(&file);

        QString bannerMessage;
        bool processBannerMessage = false;

        while (!in.atEnd()) {
            const QString line{ in.readLine() };
            Logger::instance().addMessage(line);

            if (line == QLatin1String("--------------------- BANNER ---------------------")) {
                processBannerMessage = true;
                continue;
            }
            if (line == QLatin1String("------------------- BANNER end -------------------")) {
                processBannerMessage = false;
                continue;
            }
            if (processBannerMessage) {
                bannerMessage += line + "\n";
            }
        }
        file.close();
        if (file.remove() != true) {
            Logger::instance().addMessage(QLatin1String("Could not remove ") + QDir::toNativeSeparators(tfile) + ": " + file.errorString());
        }

        if (ss->get_batch_mode() != true && bannerMessage.isEmpty() == false) {
            // TODO: msgbox title; e.g. Accept/Continue + Disconnect on buttons
            MyMsgBox msgBox(this->m,
                bannerMessage,
                QString(""),
                QString("Accept"));
            msgBox.show();
            if (msgBox.result() == false) {
                this->m->on_disconnectClicked();
            }
        }
    } else {
        Logger::instance().addMessage(QLatin1String("Could not open ") + QDir::toNativeSeparators(tfile) + ": " + file.errorString());
    }
}

QByteArray VpnInfo::generateUniqueInterfaceName()
{
    QByteArray ret;

    //generate a hash from server_gateway (as inputted) and username
    QString input = this->ss->get_server_gateway();
    input += this->ss->get_username();

    uint uhash = qHash(input.toLatin1(), 0);
    QByteArray hash = QString::number(uhash,16).toLatin1();

    ret = mUrl.host().append("_").append(hash).toUtf8();

    return ret;
}




