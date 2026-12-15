/*
 * Copyright (C) 2014 Red Hat
 * Copyright (C) 2016 by Lubomír Carik <Lubomir.Carik@gmail.com>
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

#include "branding_migration.h"
#include "translate.h"
#include "common.h"
#include "config.h"
#include "dialog/MyInputDialog.h"
#include "dialog/list_sources.h"
#include "dialog/rockblack.h"
#include "dialog/mainwindow.h"
#include "dialog/splitlists.h"
#include "server_storage.h"
#include "openconnect-gui.h"

#include "FileLogger.h"
#include "logger.h"

extern "C" {
#include <gnutls/pkcs11.h>
}

#include <QApplication>
#include "i18n.h"
#if !defined(_WIN32) && !defined(PROJ_GNUTLS_DEBUG)
#include <QMessageBox>
#endif
#include <QCommandLineParser>
#include <QStandardPaths>
#include <QDir>
#include <QSettings>
#include <QFile>
#include <QSaveFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QDateTime>
#include <QUuid>
#include "cryptdata.h"
#include <OcSettings.h>
#include <QtSingleApplication>

#ifdef Q_OS_WIN
#include <QAbstractNativeEventFilter>
#include "windows/login_tasks.h"
#include <windows.h>

/* Завершение сеанса Windows (выключение, перезагрузка, выход пользователя).
 * До закрытия программы возвращаем системный DNS, иначе следующая загрузка
 * получит DNS 127.0.0.1 без работающего резолвера — «нет интернета». */
class SessionEndFilter : public QAbstractNativeEventFilter
{
public:
    explicit SessionEndFilter(MainWindow* window) : m_window(window) {}
    bool nativeEventFilter(const QByteArray&, void* message, qintptr*) override
    {
        auto* msg = static_cast<MSG*>(message);
        if (msg && (msg->message == WM_QUERYENDSESSION || msg->message == WM_ENDSESSION)) {
            if (!m_done) {
                m_done = true;
                if (m_window) m_window->shutdownPrepare();
            }
        }
        return false;
    }
private:
    MainWindow* m_window = nullptr;
    bool m_done = false;
};
#endif

#ifdef __MACH__
#include <Security/Security.h>
#include <mach-o/dyld.h>
#if defined(Q_OS_MACOS)
#include <objc/message.h>
#include <objc/runtime.h>
#endif
#endif

#include <csignal>
#include <cstdio>

int run_selftest();

/* Перенос профиля между компьютерами без GUI: файл .nrprofile содержит
 * сервер, режим, сети, домены, списки и закрытый ключ клиента. */
namespace profile_io {

static bool exportProfile(const QString& outPath, const QString& label, QString* error)
{
    OcSettings settings;
    QString name = label;
    if (name.isEmpty())
        name = settings.value(QStringLiteral("Profiles/currentLabel")).toString();
    if (name.isEmpty()) {
        const QStringList groups = settings.childGroups();
        for (const QString& group : groups) {
            if (group.startsWith(QStringLiteral("server:"))) {
                name = group.mid(7);
                break;
            }
        }
    }
    const QString group = QStringLiteral("server:") + name;
    if (name.isEmpty() || !settings.childGroups().contains(group)) {
        *error = T("профиль не найден");
        return false;
    }
    settings.beginGroup(group);
    QVariantMap values;
    for (const QString& key : settings.childKeys()) values.insert(key, settings.value(key));
    settings.endGroup();
    const QString gateway = values.value(QStringLiteral("server")).toString();
    QJsonObject profile;
    for (auto it = values.constBegin(); it != values.constEnd(); ++it) {
        const QString key = it.key();
        const QVariant value = it.value();
        /* Пароль не выгружаем: он зашифрован DPAPI и привязан к учётной
         * записи Windows, на другом компьютере всё равно не расшифруется. */
        if (key == QStringLiteral("password")) {
            profile.insert(key, QString());
        } else if (key == QStringLiteral("client-key")) {
            QString plain;
            if (!CryptData::decode(gateway, value.toString().toUtf8(), plain)
                && value.toString().contains(QStringLiteral("-----BEGIN")))
                plain = value.toString();
            if (plain.isEmpty()) {
                *error = T("не удалось прочитать ключ профиля");
                return false;
            }
            profile.insert(key, plain);
        } else if (value.type() == QVariant::ByteArray) {
            profile.insert(key, QString::fromUtf8(value.toByteArray()));
        } else {
            profile.insert(key, value.toString());
        }
    }
    const QJsonObject root{
        { QStringLiteral("format"), QStringLiteral("neoroute-profile") },
        { QStringLiteral("version"), 1 },
        { QStringLiteral("exported"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate) },
        { QStringLiteral("name"), name },
        { QStringLiteral("profile"), profile }
    };
    QSaveFile file(outPath);
    if (!file.open(QIODevice::WriteOnly)
        || file.write(QJsonDocument(root).toJson(QJsonDocument::Indented)) <= 0 || !file.commit()) {
        *error = T("не удалось записать %1").arg(outPath);
        return false;
    }
    return true;
}

static bool importProfile(const QString& inPath, QString* error)
{
    QFile file(inPath);
    if (!file.open(QIODevice::ReadOnly)) {
        *error = T("не удалось открыть %1").arg(inPath);
        return false;
    }
    QJsonParseError parseError {};
    const QJsonObject root = QJsonDocument::fromJson(file.readAll(), &parseError).object();
    const QJsonObject profile = root.value(QStringLiteral("profile")).toObject();
    if (parseError.error != QJsonParseError::NoError
        || root.value(QStringLiteral("format")).toString() != QStringLiteral("neoroute-profile")
        || profile.isEmpty()) {
        *error = T("это не файл профиля NeoRoute");
        return false;
    }
    const QString server = profile.value(QStringLiteral("server")).toString();
    const QString cert = profile.value(QStringLiteral("client-cert")).toString();
    const QString key = profile.value(QStringLiteral("client-key")).toString();
    /* При входе по логину и паролю клиентского сертификата нет — это
     * допустимый профиль. Отвергаем только пустой сервер и неполную пару. */
    if (server.isEmpty() || cert.isEmpty() != key.isEmpty()) {
        *error = T("в файле нет сервера или неполная пара «сертификат — ключ»");
        return false;
    }
    QString name = root.value(QStringLiteral("name")).toString();
    if (name.isEmpty()) name = server;
    OcSettings settings;
    const QString group = QStringLiteral("server:") + name;
    if (settings.childGroups().contains(group)) settings.remove(group);
    for (auto it = profile.constBegin(); it != profile.constEnd(); ++it)
        settings.setValue(group + QLatin1Char('/') + it.key(), it.value().toVariant());
    if (!settings.contains(group + QStringLiteral("/neoroute-id")))
        settings.setValue(group + QStringLiteral("/neoroute-id"),
            QUuid::createUuid().toString(QUuid::WithoutBraces));
    settings.setValue(QStringLiteral("Profiles/currentLabel"), name);
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        *error = T("не удалось сохранить профиль");
        return false;
    }
    return true;
}

} // namespace profile_io

static void log_callback(int level, const char* str)
{
    Logger::instance().addMessage(QString(str).trimmed(),
        Logger::MessageType::DEBUG,
        Logger::ComponentType::GNUTLS);
}

#if defined(Q_OS_MACOS) && defined(PROJ_ADMIN_PRIV_ELEVATION)
bool relaunch_as_root()
{
    QMessageBox msgBox;
    char appPath[2048];
    uint32_t size = sizeof(appPath);
    AuthorizationRef authRef;
    OSStatus status;

    /* Get the path of the current program */
    if (_NSGetExecutablePath(appPath, &size) != 0) {
        msgBox.setText(T("Could not get program path to elevate privileges."));
        return false;
    }

    status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment,
        kAuthorizationFlagDefaults, &authRef);

    if (status != errAuthorizationSuccess) {
        msgBox.setText(T("Failed to create authorization reference."));
        return false;
    }
    status = AuthorizationExecuteWithPrivileges(authRef, appPath,
        kAuthorizationFlagDefaults, NULL, NULL);
    AuthorizationFree(authRef, kAuthorizationFlagDestroyRights);

    if (status == errAuthorizationSuccess) {
        /* We've successfully re-launched with root privs. */
        return true;
    }

    return false;
}
#endif

int pin_callback(void* userdata, int attempt, const char* token_url,
    const char* token_label, unsigned flags, char* pin,
    size_t pin_max)
{
    QString type = T("user");
    if (flags & GNUTLS_PIN_SO) {
        type = T("security officer");
    }

    QString outtext = T("Please enter the %1 PIN for %2.").arg(type).arg(token_label);
    if (flags & GNUTLS_PKCS11_PIN_FINAL_TRY) {
        outtext += T(" This is the FINAL try!");
    }
    if (flags & GNUTLS_PKCS11_PIN_COUNT_LOW) {
        outtext += T(" Only few tries before token lock!");
    }

    MainWindow* w = (MainWindow*)userdata;
    MyInputDialog dialog(w, QLatin1String(token_url), outtext, QLineEdit::Password);
    dialog.show();

    QString text;
    bool ok = dialog.result(text);
    if (ok == false) {
        return -1;
    }

    snprintf(pin, pin_max, "%s", text.toLatin1().data());
    return 0;
}

int main(int argc, char* argv[])
{
    /* Диагностический режим: проверка правил без запуска интерфейса. */
    for (int i = 1; i < argc; ++i) {
        if (QString::fromLocal8Bit(argv[i]) == QStringLiteral("--self-test")) {
            return run_selftest();
        }
    }

    bool haveTray = false;

    qputenv("LOG2FILE", "1");

    qRegisterMetaType<Logger::Message>();

#if defined(Q_OS_MACOS) && defined(PROJ_ADMIN_PRIV_ELEVATION)
    /* Re-launching with root privs on OS X needs Qt to allow setsuid */
    QApplication::setSetuidAllowed(true);
#endif
    QCoreApplication::setApplicationName(QStringLiteral(APP_DISPLAY_NAME));
    QCoreApplication::setApplicationVersion(PROJECT_VERSION);
    QCoreApplication::setOrganizationName(PRODUCT_NAME_COMPANY);
    QCoreApplication::setOrganizationDomain(PRODUCT_NAME_COMPANY_DOMAIN);

    /* Фоновые режимы (обновление списков/rockblack) выполняются в этом же
     * бинарнике, но БЕЗ GUI-стека (QCoreApplication): на macOS GUI-процесс
     * того же бандла появлялся второй иконкой в Dock. */
    {
        bool headless = false;
        const QString arg1 = argc >= 2 ? QString::fromLocal8Bit(argv[1]) : QString();
        if (arg1 == QStringLiteral("--update-rockblack") || arg1 == QStringLiteral("--refresh-lists")
            || arg1 == QStringLiteral("--export-profile") || arg1 == QStringLiteral("--import-profile")
            || arg1 == QStringLiteral("--set-autostart") || arg1 == QStringLiteral("--print-i18n")) {
            headless = true;
        }
        if (headless) {
            QCoreApplication headlessApp(argc, argv);
            if (arg1 == QStringLiteral("--export-profile") || arg1 == QStringLiteral("--import-profile")) {
                const QString path = argc >= 3 ? QString::fromLocal8Bit(argv[2]) : QString();
                const QString label = argc >= 4 ? QString::fromLocal8Bit(argv[3]) : QString();
                if (path.isEmpty()) {
                    fprintf(stderr, "usage: --export-profile <file> [profile] | --import-profile <file>\n");
                    return 2;
                }
                QString error;
                const bool ok = arg1 == QStringLiteral("--export-profile")
                    ? profile_io::exportProfile(path, label, &error)
                    : profile_io::importProfile(path, &error);
                if (!ok) {
                    fprintf(stderr, "%s\n", qPrintable(error));
                    return 1;
                }
                printf("%s\n", qPrintable(ok ? QStringLiteral("ok") : error));
                return 0;
            }
            if (arg1 == QStringLiteral("--print-i18n")) {
                /* Проверка переводов: какие файлы найдены и что реально выводится. */
                const QStringList langs = Translations::available();
                printf("dir=%s\n", qPrintable(Translations::directory()));
                printf("available=%s\n", qPrintable(langs.join(QLatin1Char(','))));
                printf("effective=%s\n", qPrintable(Translations::effectiveCode()));
                const QString requested = argc >= 3 ? QString::fromLocal8Bit(argv[2])
                                                   : Translations::effectiveCode();
                const QString used = Translations::install(headlessApp, requested);
                printf("installed=%s\n", qPrintable(used));
                printf("sample.disconnected=%s\n", qPrintable(QCoreApplication::translate("MainWindow", "Отключено")));
                return 0;
            }
            if (arg1 == QStringLiteral("--set-autostart")) {
                /* Управление автозапуском без GUI: удобно проверить, что
                 * механизм действительно создаёт/удаляет запись в системе. */
                const QString mode = argc >= 3 ? QString::fromLocal8Bit(argv[2]) : QString();
#ifdef Q_OS_WIN
                LoginTasks::Scheduler tasks;
                const bool autoConnect = OcSettings().value(QStringLiteral("Settings/connectOnStart"), true).toBool();
                if (mode == QStringLiteral("install")) return tasks.install(autoConnect) ? 0 : 1;
                if (mode == QStringLiteral("uninstall")) return tasks.uninstall() ? 0 : 1;
#endif
                const bool enable = mode == QStringLiteral("on");
                if (!enable && mode != QStringLiteral("off")) {
                    fprintf(stderr, "usage: --set-autostart on|off\n");
                    return 2;
                }
#ifdef Q_OS_WIN
                const bool ok = tasks.setLogin(enable, autoConnect);
                printf("%s\n", ok ? "ok" : "error");
                return ok ? 0 : 1;
#elif defined(Q_OS_MACOS)
                const QString exe = QCoreApplication::applicationFilePath();
                const QString plist = QDir::homePath()
                    + QStringLiteral("/Library/LaunchAgents/ru.neoroute.vpn.login.plist");
                if (!enable) {
                    QFile::remove(plist);
                    printf("off\n");
                    return 0;
                }
                QDir().mkpath(QFileInfo(plist).absolutePath());
                QFile file(plist);
                if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                    fprintf(stderr, "cannot write %s\n", qPrintable(plist));
                    return 1;
                }
                QString quoted = exe;
                quoted.replace(QLatin1Char('&'), QStringLiteral("&amp;")).replace(QLatin1Char('<'), QStringLiteral("&lt;"));
                file.write(QStringLiteral(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    "<plist version=\"1.0\">\n<dict>\n"
                    "    <key>Label</key><string>ru.neoroute.vpn.login</string>\n"
                    "    <key>ProgramArguments</key>\n    <array>\n        <string>%1</string>\n    </array>\n"
                    "    <key>RunAtLoad</key><true/>\n"
                    "    <key>LimitLoadToSessionType</key><string>Aqua</string>\n"
                    "</dict>\n</plist>\n").arg(quoted).toUtf8());
                file.close();
                printf("on\n");
                return 0;
#else
                fprintf(stderr, "not supported\n");
                return 1;
#endif
            }
            if (arg1 == QStringLiteral("--update-rockblack")) {
                QString error;
                const int count = RockBlack::update(&error);
                if (count < 0) {
                    Logger::instance().addMessage(T("RockBlack: ошибка — %1").arg(error));
                    return 1;
                }
                Logger::instance().addMessage(T("RockBlack: сервисов обновлено %1").arg(count));
                return 0;
            }
            // --refresh-lists
            QString profile = argc >= 3 ? QString::fromLocal8Bit(argv[2]) : QString();
            StoredServer server;
            if (server.load(profile) >= 0) {
                const QStringList urls = ListSources::enabled_urls(server.get_split_list_urls());
                Logger::instance().addMessage(T("Фоновое обновление списков: %1 источник(ов)").arg(urls.size()));
                for (const QString& url : urls) {
                    QString err;
                    SplitRules::FilterStats dropped;
                    const int count = SplitLists::download(url, &err, {}, &dropped);
                    if (count < 0) {
                        Logger::instance().addMessage(T("Список не загружен: %1 — %2").arg(url, err));
                    } else {
                        Logger::instance().addMessage(T("Список загружен: %1 записей, отфильтровано: широких сетей %2, порно %3 (%4)")
                            .arg(count).arg(dropped.broadNets).arg(dropped.adultDomains).arg(url));
                    }
                }
            }
            return 0;
        }
    }

    QtSingleApplication app(argc, argv);

    /* Язык интерфейса: выбор из настроек, иначе по языку системы.
     * Файлы переводов лежат в каталоге translations рядом с программой. */
    Translations::install(app, Translations::effectiveCode());

    const bool alreadyRunning = app.isRunning();
    if (!alreadyRunning) {
        BrandingMigration::run();
    }
    if (alreadyRunning) {
        OcSettings settings;
        if (settings.value("Settings/singleInstanceMode", true).toBool()) {
            app.sendMessage("Wake up!");
            return 0;
        }
    }
    /* Window titles are set explicitly; keep Qt from appending the app name */
    app.setApplicationDisplayName(QString());
    app.setWindowIcon(QIcon(QStringLiteral(":/images/neoroute.png")));
    /* Fusion: native Win11 style draws the tab widget without a frame */
    app.setStyle(QStringLiteral("Fusion"));
    /* NeoRoute VPN — modern light theme */
    app.setStyleSheet(QStringLiteral(R"QSS(
QWidget { font-size: 13px; color: #1f2937; }
QMainWindow, QDialog { background: #f4f6fa; }

QPushButton {
    background: #ffffff; border: 1px solid #dbe1ea; border-radius: 8px;
    padding: 6px 14px; min-height: 22px;
}
QPushButton:hover { background: #f2f6ff; border-color: #b9c9e8; }
QPushButton:pressed { background: #e6eefc; }
QPushButton:disabled { color: #9aa4b2; background: #f7f8fa; border-color: #e6e9ef; }

QPushButton#connectionButton {
    background: #2f6fed; color: #ffffff; border: none; font-weight: 600; min-height: 30px;
}
QPushButton#connectionButton:hover { background: #2a63d4; }
QPushButton#connectionButton:pressed { background: #2355b8; }
QPushButton#connectionButton:disabled { background: #cfd8e6; color: #ffffff; }

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit, QTextBrowser, QListWidget {
    background: #ffffff; border: 1px solid #dbe1ea; border-radius: 8px; padding: 5px 8px;
    selection-background-color: #2f6fed; selection-color: #ffffff;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus, QTextEdit:focus {
    border-color: #2f6fed;
}
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView {
    border: 1px solid #dbe1ea; border-radius: 8px; background: #ffffff;
    selection-background-color: #eaf1ff; selection-color: #1f2937; padding: 4px;
}

QTabWidget::pane { border: 1px solid #dbe1ea; border-radius: 10px; background: #ffffff; top: -1px; }
QTabBar::tab {
    background: transparent; border: none; padding: 8px 18px; margin-right: 4px;
    color: #5b6472; border-bottom: 2px solid transparent;
}
QTabBar::tab:selected { color: #2f6fed; border-bottom: 2px solid #2f6fed; font-weight: 600; }
QTabBar::tab:hover { color: #1f2937; }

QGroupBox {
    border: 1px solid #dbe1ea; border-radius: 10px; background: #ffffff;
    margin-top: 12px; padding: 10px;
}
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 4px; color: #4b5563; }

QCheckBox { spacing: 8px; }
/* Индикатор не переопределяем: Fusion рисует настоящую галочку и понятное
   состояние фокуса, а самодельная заливка скрывала отметку выбора. */
QCheckBox::indicator { width: 16px; height: 16px; }

QListWidget { outline: none; }
QListWidget::item { padding: 4px; border-radius: 6px; }
QListWidget::item:hover { background: #f2f6ff; }
QListWidget::item:selected { background: #eaf1ff; color: #1f2937; }

QMenuBar { background: #ffffff; border-bottom: 1px solid #e6e9ef; }
QMenuBar::item { padding: 6px 12px; background: transparent; border-radius: 6px; }
QMenuBar::item:selected { background: #eaf1ff; }
QMenu { background: #ffffff; border: 1px solid #dbe1ea; border-radius: 10px; padding: 6px; }
QMenu::item { padding: 7px 24px 7px 18px; border-radius: 6px; }
QMenu::item:selected { background: #eaf1ff; }
QMenu::separator { height: 1px; background: #e6e9ef; margin: 5px 8px; }

QStatusBar { background: #ffffff; border-top: 1px solid #e6e9ef; }
QScrollBar:vertical { width: 10px; background: transparent; }
QScrollBar::handle:vertical { background: #cbd5e1; border-radius: 5px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: #a9b6c8; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; }
QWidget#dialogHeader { background: #eef4ff; border-bottom: 1px solid #dbe1ea; }
QLabel#dialogTitle { font-size: 15px; font-weight: 700; color: #1f2937; }
QPushButton#accentButton { background: #eaf1ff; color: #2f6fed; border: 1px solid #b9cdf3; font-weight: 600; padding: 6px 16px; border-radius: 8px; }
QPushButton#accentButton:hover { background: #dbe8ff; border-color: #9dbcf0; }
QPushButton#accentButton:pressed { background: #cfe0ff; }
QLabel#splitSummary { background: #f2f6ff; color: #33415c; border: 1px solid #e0e9fb; border-radius: 10px; padding: 6px 10px; }
QPushButton#primaryButton { background: #2f6fed; color: #ffffff; border: none; font-weight: 600; padding: 6px 18px; }
QPushButton#primaryButton:hover { background: #2a63d4; }
QPushButton#primaryButton:disabled { background: #cfd8e6; }
QToolTip { background: #1f2937; color: #ffffff; border: none; padding: 5px 8px; border-radius: 6px; }
QFrame#card {
    background: #ffffff; border: 1px solid #e3e8ef; border-radius: 14px;
}
QLabel#statusLabel { font-size: 21px; font-weight: 600; color: #6b7280; }
QLabel#statusLabel[state="on"] { color: #15803d; }
QLabel#statusLabel[state="busy"] { color: #a15c08; }
QLabel#statusDetail { color: #475569; font-size: 12px; padding: 0 4px 4px 4px; }
QLabel#caption { color: #55606f; font-size: 12px; }
QLabel#sectionTitle { font-size: 13px; font-weight: 700; color: #2f6fed; padding: 12px 0 6px 0; border-bottom: 1px solid #e6ebf3; }
QGroupBox::title { color: #2f6fed; font-weight: 600; }
QLabel#value { font-weight: 600; color: #1f2937; min-height: 18px; }
QLabel#splitSummary { color: #33415c; }
QLabel#statusLabel { padding: 2px 0 6px 0; }
QLabel { background: transparent; }
QToolButton { background: transparent; border: none; padding: 4px; border-radius: 6px; }
QToolButton:hover { background: #eef2f7; }
)QSS"));
    app.setQuitOnLastWindowClosed(false);

    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        haveTray=true;
    }

#if defined(Q_OS_MACOS) && defined(PROJ_ADMIN_PRIV_ELEVATION)
    if (geteuid() != 0) {
        if (relaunch_as_root()) {
            /* We have re-launched with root privs. Exit this process. */
            return 0;
        }

        QMessageBox msgBox;
        msgBox.setText(T("This program requires root privileges to fully function."));
        msgBox.setInformativeText(T("VPN connection establishment would fail."));
        msgBox.exec();
        return -1;
    }
#endif

    auto fileLog = std::make_unique<FileLogger>();
    Logger::instance().addMessage(QString("%1 (%2) logging started...").arg(app.applicationDisplayName()).arg(app.applicationVersion()));

    gnutls_global_init();
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    openconnect_init_ssl();

    QCommandLineParser parser;
    parser.setApplicationDescription(
        T("OpenConnect is a VPN client, that utilizes TLS and DTLS "
                    "for secure session establishment, and is compatible "
                    "with many VPN protocols."));
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addOption({ { "s", "server" },
        T("auto-connect to existing profile <name>"),
        T("name")

    });

    parser.addOption({ "connect", T("connect the default profile on startup") });
    /* Признак запуска из автозапуска: только в этом случае применяется
     * настройка «Запускать свёрнутым». При ручном запуске окно показывается. */
    parser.addOption({ "autostart",
        T("started by the system autostart entry, not by the user") });

    parser.process(app);
    MainWindow::setLaunchedByAutostart(parser.isSet(QStringLiteral("autostart")));

    const QString profileName{ parser.value(QLatin1String("server")) };
    MainWindow mainWindow(nullptr, haveTray, profileName);
    app.setActivationWindow(&mainWindow);
#ifdef PROJ_PKCS11
    gnutls_pkcs11_set_pin_function(pin_callback, &mainWindow);
#endif
    gnutls_global_set_log_function(log_callback);
#ifdef PROJ_GNUTLS_DEBUG
    gnutls_global_set_log_level(3);
#endif

    mainWindow.show();
#ifdef Q_OS_WIN
    /* Автозапуск + «запускать в свёрнутом виде»: показываем окно и сразу
     * сворачиваем, иначе состояние окна сбрасывалось при show(). */
    if (MainWindow::isLaunchedByAutostart()) {
        OcSettings windowSettings;
        if (windowSettings.value(QStringLiteral("Settings/startMinimized"), false).toBool()) {
            QTimer::singleShot(0, &mainWindow, [&mainWindow]() { mainWindow.showMinimized(); });
        }
    }
#endif

    /* Диагностика смены языка без мыши: NEOROUTE_SWITCH_LANGUAGE=<код>.
     * Используется тот же путь, что и пункт меню «Язык». */
    {
        const QByteArray probe = qgetenv("NEOROUTE_SWITCH_LANGUAGE");
        if (!probe.isEmpty()) {
            const QString code = QString::fromUtf8(probe);
            QTimer::singleShot(2500, &mainWindow, [&mainWindow, code]() {
                OcSettings settings;
                settings.setValue(QStringLiteral("Settings/language"), code);
                settings.sync();
                Translations::install(*qApp, code.isEmpty() ? Translations::systemCode() : code);
                mainWindow.retranslateAfterLanguageChange();
            });
        }
    }
    {
        /* Признак автозапуска действует только на первое окно. */
    }
    if (app.arguments().contains(QStringLiteral("--connect"))) {
        mainWindow.set_startup_connect(true);
    }
    mainWindow.setWindowTitle(QStringLiteral(APP_DISPLAY_NAME) + QLatin1String(" ") + QLatin1String(PROJECT_VERSION));

#ifdef Q_OS_WIN
    SessionEndFilter sessionEndFilter(&mainWindow);
    app.installNativeEventFilter(&sessionEndFilter);
#endif
    QObject::connect(&app, &QtSingleApplication::messageReceived,
        [&mainWindow](const QString& message) {
            Logger::instance().addMessage(message);
            /* Второй запуск по иконке: показать уже работающее окно. Раньше
             * сообщение только писалось в журнал, и окно оставалось в трее. */
            mainWindow.bringToFront();
        });
    return app.exec();
}






















