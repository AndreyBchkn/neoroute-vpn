/*
 * Copyright (C) 2014, 2015 Red Hat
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

#include "mainwindow.h"

#include "../updater.h"
#include "../translate.h"
#include <QLocalSocket>
#include "NewProfileDialog.h"
#include "config.h"
#include "editdialog.h"
#include "logdialog.h"
#include "openconnect-gui.h"
#include "server_storage.h"
#include "timestamp.h"
#include "ui_mainwindow.h"
#include "vpninfo.h"
#include "logger.h"

extern "C" {
#include <gnutls/gnutls.h>
}
#include <spdlog/spdlog.h>

#include <QCloseEvent>
#include <QDateTime>
#include <QDesktopServices>
#include <QEventLoop>
#include <QNetworkRequest>
#include <QDialog>
#include <QEventTransition>
#include <QFileSelector>
#include <QFutureWatcher>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QDialogButtonBox>
#include <QInputDialog>
#include <QMessageBox>
#include <OcSettings.h>
#include <QSignalTransition>
#include <QStateMachine>
#include <QUrl>
#include <QSslSocket>
#include <QColor>
#include <QLinearGradient>
#include <QPainter>
#include <QPixmap>
#include <QRadialGradient>

/* Modern status badge: soft circle with a power glyph (no padlock) */
static QPixmap make_status_badge(const QColor& color, qreal scale = 1.0)
{
    const int size = int(112 * scale);
    QPixmap pm(size, size);
    pm.fill(Qt::transparent);

    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);

    QColor glow = color;
    glow.setAlpha(38);
    QRadialGradient halo(size / 2.0, size / 2.0, size / 2.0);
    halo.setColorAt(0.0, glow);
    halo.setColorAt(0.75, glow);
    halo.setColorAt(1.0, QColor(255, 255, 255, 0));
    p.setPen(Qt::NoPen);
    p.setBrush(halo);
    p.drawEllipse(0, 0, size, size);

    QLinearGradient fill(size * 0.2, size * 0.15, size * 0.8, size * 0.9);
    fill.setColorAt(0.0, color.lighter(112));
    fill.setColorAt(1.0, color.darker(112));
    p.setBrush(fill);
    p.drawEllipse(int(size * 0.16), int(size * 0.16), int(size * 0.68), int(size * 0.68));

    QPen pen(Qt::white, size * 0.075, Qt::SolidLine, Qt::RoundCap);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    const QRectF arc(size * 0.30, size * 0.30, size * 0.40, size * 0.40);
    p.drawArc(arc, 118 * 16, 304 * 16);
    p.drawLine(QPointF(size / 2.0, size * 0.255), QPointF(size / 2.0, size * 0.47));

    p.end();
    return pm;
}

#include "list_sources.h"
#include "catalog_store.h"
#include "neohelpdialog.h"
#include <QLinearGradient>
#include <QPainter>
#include <QRadialGradient>
#include <QProcess>
#include <QSettings>
#include <QSet>
#include <QTemporaryDir>
#include <QUdpSocket>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>
#include <QHostAddress>
#include <QSaveFile>
#include <QFileDialog>
#include "cryptdata.h"
#include <QSignalBlocker>
#include <QUuid>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QToolButton>
#include <QVBoxLayout>
#include <QGridLayout>
#include "splitrules.h"
#include "splitrulesdialog.h"
#include "cisco_discovery.h"
#include "../i18n.h"
#include <QTimer>
#include <QNetworkReply>
#include <QLocalServer>
#include <QElapsedTimer>
#include <QThread>
#include <QNetworkAccessManager>
#include <QtConcurrent/QtConcurrentRun>
#include <QtNetwork/QNetworkProxy>
#include <QtNetwork/QNetworkProxyFactory>
#include <QtNetwork/QNetworkProxyQuery>

#include <cmath>
#include <memory>
#include <utility>
#include <cstdarg>
#include <cstdio>

#ifdef _WIN32
#define pipe_write(x, y, z) send(x, y, z, 0)
#else
#define pipe_write(x, y, z) write(x, y, z)
#endif

static int app_loglevel_tab(int mode)
{
    // keep in sync with the order of the QAction items in src/dialog/mainwindow.ui
    switch (mode) {
    case PRG_ERR:
        return 0;
    case PRG_INFO:
        return 1;
    case PRG_DEBUG:
        return 2;
    case PRG_TRACE:
        return 3;
    default:
        return -1;
    }
}

static int app_loglevel_rtab[] = {
    // keep in sync with the order of the QAction items in src/dialog/mainwindow.ui
    PRG_ERR,   // [0]
    PRG_INFO,  // [1]
    PRG_DEBUG, // [2]
    PRG_TRACE  // [3]
};


namespace {
bool& launchedByAutostartFlag()
{
    static bool value = false;
    return value;
}
} // namespace

void MainWindow::setLaunchedByAutostart(bool on) { launchedByAutostartFlag() = on; }
bool MainWindow::isLaunchedByAutostart() { return launchedByAutostartFlag(); }

MainWindow::MainWindow(QWidget* parent, bool useTray, const QString profileName)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{

    m_useTray = useTray;    ui->setupUi(this);


    connect(ui->viewLogButton, &QPushButton::clicked,
        this, &MainWindow::createLogDialog);

    timer = new QTimer(this);
    routeWatchdog = new QTimer(this);
    routeWatchdog->setInterval(500);
    connect(routeWatchdog, &QTimer::timeout, this, &MainWindow::refresh_route_health);
    statusLabel = nullptr;
    this->cmd_fd = INVALID_SOCKET;

    connect(ui->actionQuit, &QAction::triggered, this, &MainWindow::requestQuit);
    connect(&futureWatcher, &QFutureWatcher<VpnSessionResult>::finished,
            this, &MainWindow::onSessionFinished);
    connect(timer, &QTimer::timeout,
        this, &MainWindow::request_update_stats,
        Qt::QueuedConnection);
    connect(ui->serverList->lineEdit(), &QLineEdit::returnPressed,
        this, &MainWindow::on_connectClicked,
        Qt::QueuedConnection);
    connect(this, &MainWindow::vpn_ready_sig, this,
        [this](const QString& d, const QString& v4, const QString& v6,
               const QString& cstp, const QString& dtls) {
            if (connectionState != STATUS_CONNECTING || workerDone) return;
            dns = d;
            ip = v4;
            ip6 = v6;
            cstp_cipher = cstp;
            dtls_cipher = dtls;
            changeStatus(STATUS_CONNECTED);
#ifdef Q_OS_WIN
            /* Локальный DNS поднимаем сразу, как только скрипт записал
             * context.json. Раньше здесь стояла фиксированная пауза 1,5 с —
             * это была самая дорогая задержка подключения. */
            startSplitDnsWhenReady();
#endif
        }, Qt::QueuedConnection);
    connect(ui->connectionButton, &QPushButton::clicked, this, [this]() {
        if (connectionState == STATUS_DISCONNECTED) on_connectClicked();
        else on_disconnectClicked();
    });
    connect(this, &MainWindow::stats_changed_sig,
        this, &MainWindow::statsChanged,
        Qt::QueuedConnection);

    ui->iconLabel->setPixmap(make_status_badge(QColor(QStringLiteral("#94a3b8"))));
    if (this->statusLabel) { this->statusLabel->setText(T("Отключено")); this->statusLabel->setProperty("state", "off"); this->statusLabel->style()->unpolish(this->statusLabel); this->statusLabel->style()->polish(this->statusLabel); }
    const QString dash = QStringLiteral("—");
    ui->ipV4Label->setText(dash); ui->ipV6Label->setText(dash); ui->dnsLabel->setText(dash);
    ui->cipherCSTPLabel->setText(dash); ui->cipherDTLSLabel->setText(dash);
    ui->downloadLabel->setText(dash); ui->uploadLabel->setText(dash);
    QNetworkProxyFactory::setUseSystemConfiguration(true);

    if (useTray) {
        createTrayIcon();

        connect(m_trayIcon, &QSystemTrayIcon::activated,
            this, &MainWindow::iconActivated);

        QFileSelector selector;
        QIcon icon(selector.select(QStringLiteral(":/images/network-disconnected.png")));
        icon.setIsMask(true);
        m_trayIcon->setIcon(icon);
        m_trayIcon->show();
    } else {
        Logger::instance().addMessage(QStringLiteral("Система не поддерживает значок в области уведомлений"));
        m_trayIcon = nullptr;
    }

    connect(ui->serverList, &QComboBox::currentTextChanged, this, [this]() {
        rebuildProfileSwitchMenu();
        updateProfileUi();
        updateRoutingSummary();
    });
    reload_settings();
    sanitize_installed_profiles();
    if (!profileName.isEmpty()) {
        QTimer::singleShot(0, this, [this, profileName]() {
            const int index = ui->serverList->findText(profileName, Qt::MatchFixedString | Qt::MatchCaseSensitive);
            if (index >= 0) {
                ui->serverList->setCurrentIndex(index);
                on_connectClicked();
            } else {
                QMessageBox::warning(this, T("Не удалось подключиться"),
                                     T("Профиль «%1» не найден.").arg(profileName));
            }
        });
    }

    QMenu* serverProfilesMenu = new QMenu(this);
    serverProfilesMenu->addAction(ui->actionNewProfile);
    serverProfilesMenu->addAction(ui->actionNewProfileAdvanced);
    serverProfilesMenu->addAction(ui->actionEditSelectedProfile);
    actionRenameProfile = serverProfilesMenu->addAction(T("Переименовать профиль…"));
    connect(actionRenameProfile, &QAction::triggered,
        this, &MainWindow::on_actionRenameProfile_triggered);
    actionDuplicateProfile = serverProfilesMenu->addAction(T("Дублировать профиль"));
    connect(actionDuplicateProfile, &QAction::triggered,
        this, &MainWindow::on_actionDuplicateProfile_triggered);
    serverProfilesMenu->addSeparator();
    auto* exportAction = serverProfilesMenu->addAction(T("Экспорт профиля в файл…"));
    connect(exportAction, &QAction::triggered,
        this, &MainWindow::on_actionExportProfile_triggered);
    auto* importAction = serverProfilesMenu->addAction(T("Импорт профиля из файла…"));
    connect(importAction, &QAction::triggered,
        this, &MainWindow::on_actionImportProfile_triggered);
    serverProfilesMenu->addAction(ui->actionRemoveSelectedProfile);
    serverProfilesMenu->addSeparator();
#ifdef Q_OS_WIN
    actionDefaultProfile = serverProfilesMenu->addAction(T("Использовать при входе в Windows"));
#else
    actionDefaultProfile = serverProfilesMenu->addAction(T("Использовать при автозапуске"));
#endif
    actionDefaultProfile->setCheckable(true);
    connect(actionDefaultProfile, &QAction::triggered, this, &MainWindow::rememberStartupProfile);
#ifdef Q_OS_WIN
    actionCiscoImport = serverProfilesMenu->addAction(T("Импортировать профиль Cisco…"));
    connect(actionCiscoImport, &QAction::triggered, this, [this]() {
        if (connectionState != STATUS_DISCONNECTED) return;
        const auto discovery = CiscoDiscovery::discover();
        if (discovery.profiles.isEmpty()) {
            QMessageBox::information(this, T("Импорт Cisco"), discovery.hadUnreadableProfiles
                ? T("Ни одного профиля не прочитано. Проверьте доступ к файлам Cisco или создайте профиль вручную.")
                : T("На этом компьютере не найдено профилей Cisco Secure Client."));
            return;
        }
        QStringList items;
        for (const auto& profile : discovery.profiles)
            items << T("%1 — %2").arg(profile.name, profile.gateway);
        bool accepted = false;
        const QString selected = QInputDialog::getItem(this, T("Импорт Cisco"),
            T("Будут перенесены только адрес и название. Пароль и закрытый ключ не копируются.\n"
               "При необходимости выберите сертификат в системном хранилище в настройках профиля."),
            items, 0, false, &accepted);
        const int chosen = items.indexOf(selected);
        if (!accepted || chosen < 0) return;
        const auto& profile = discovery.profiles.at(chosen);
        OcSettings settings;
        QString label = profile.name.isEmpty() ? profile.gateway : profile.name;
        const QString base = label;
        for (int i = 2; settings.contains(QStringLiteral("server:") + label + QStringLiteral("/server")); ++i) {
            const QString existing = settings.value(QStringLiteral("server:") + label + QStringLiteral("/server")).toString();
            if (QUrl::fromUserInput(existing).host().compare(QUrl(profile.gateway).host(), Qt::CaseInsensitive) == 0
                && QUrl::fromUserInput(existing).port(443) == QUrl(profile.gateway).port(443)) {
                QMessageBox::information(this, T("Импорт Cisco"), T("Этот профиль уже существует и не был изменён."));
                ui->serverList->setCurrentText(label);
                return;
            }
            label = T("%1 (Cisco %2)").arg(base).arg(i);
        }
        const QString group = QStringLiteral("server:") + label;
        settings.setValue(group + QStringLiteral("/server"), profile.gateway);
        settings.setValue(group + QStringLiteral("/protocol-name"), QStringLiteral("anyconnect"));
        settings.sync();
        if (settings.status() != QSettings::NoError) {
            QMessageBox::warning(this, T("Импорт Cisco"), T("Не удалось сохранить профиль."));
            return;
        }
        reload_settings();
        ui->serverList->setCurrentText(label);
        QMessageBox::information(this, T("Импорт Cisco"), T("Профиль создан. Пароль и ключ не переносились."));
    });
#endif
    /* Оба меню профилей (в контексте списка серверов и «Файл → Профили»)
     * показывают один и тот же набор действий. */
    if (!profileSwitchMenu) {
        profileSwitchMenu = new QMenu(T("Переключить профиль"), serverProfilesMenu);
        serverProfilesMenu->insertMenu(serverProfilesMenu->actions().isEmpty()
                                           ? nullptr : serverProfilesMenu->actions().first(),
                                       profileSwitchMenu);
        rebuildProfileSwitchMenu();
    }
    ui->menuProfiles->clear();
    for (QAction* action : serverProfilesMenu->actions())
        ui->menuProfiles->addAction(action);
    ui->serverListControl->setMenu(serverProfilesMenu);

    // Window preferences are loaded after the modern size constraints are in place.
    readSettings();
    // TODO: initial app window state machine
    m_appWindowStateMachine = new QStateMachine(this);

    QState* s111_normalWindow = new QState();
    m_appWindowStateMachine->addState(s111_normalWindow);
    s111_normalWindow->assignProperty(ui->actionRestore, "enabled", false);
    s111_normalWindow->assignProperty(ui->actionMinimize, "enabled", true);

    QState* s112_minimizedWindow = new QState();
    m_appWindowStateMachine->addState(s112_minimizedWindow);
    connect(s112_minimizedWindow, &QState::entered, [=]() {
        showMinimized();
        if (ui->actionMinimizeToTheNotificationArea->isChecked()) {
            QTimer::singleShot(10, this, SLOT(hide()));
        }
    });
    connect(s112_minimizedWindow, &QState::exited, [=]() {
        this->showNormal();
        if (ui->actionMinimizeToTheNotificationArea->isChecked()) {
            show();
            raise();
            activateWindow();
        }
    });
    s112_minimizedWindow->assignProperty(ui->actionRestore, "enabled", true);
    s112_minimizedWindow->assignProperty(ui->actionMinimize, "enabled", false);

    /* «Запускать свёрнутым» — только при старте из автозапуска. При ручном
     * запуске по иконке окно обязано показаться. */
    if (ui->actionStartMinimized->isChecked() && isLaunchedByAutostart()) {
        m_appWindowStateMachine->setInitialState(s112_minimizedWindow);
    } else {
        m_appWindowStateMachine->setInitialState(s111_normalWindow);
    }

    // TODO: move outside...
    class MinimizeEventTransition : public QEventTransition {
    public:
        MinimizeEventTransition(QMainWindow* mw, Qt::WindowState state)
            : QEventTransition(mw, QEvent::WindowStateChange)
            , m_mw(mw)
            , m_state(state)
        {
        }

    protected:
        bool eventTest(QEvent* e) override
        {
            if (!QEventTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::WrappedEvent* we = static_cast<QStateMachine::WrappedEvent*>(e);
            if (we->event()->type() == QEvent::WindowStateChange) {
                return (m_mw->windowState() == m_state);
            }
            return false;
        }

    private:
        QMainWindow* m_mw;
        Qt::WindowState m_state;
    };
    // TODO: move outside...
    class RestoreEventTransition : public QEventTransition {
    public:
        RestoreEventTransition(QMainWindow* mw, Qt::WindowState state)
            : QEventTransition(mw, QEvent::WindowStateChange)
            , m_mw(mw)
            , m_state(state)
        {
        }

    protected:
        bool eventTest(QEvent* e) override
        {
            if (!QEventTransition::eventTest(e)) {
                return false;
            }
            QStateMachine::WrappedEvent* we = static_cast<QStateMachine::WrappedEvent*>(e);
            if (we->event()->type() == QEvent::WindowStateChange) {
                return (m_mw->windowState() == m_state);
            }
            return false;
        }

    private:
        QMainWindow* m_mw;
        Qt::WindowState m_state;
    };

    MinimizeEventTransition* minimizeEvent = new MinimizeEventTransition(this, Qt::WindowMinimized);
    minimizeEvent->setTargetState(s112_minimizedWindow);
    s111_normalWindow->addTransition(minimizeEvent);

    RestoreEventTransition* restoreEvent = new RestoreEventTransition(this, Qt::WindowNoState);
    restoreEvent->setTargetState(s111_normalWindow);
    s112_minimizedWindow->addTransition(restoreEvent);

    // start timer to check latest version
    /* Auto update check disabled: this is a fork, upstream versions do not apply */

    this->setWindowTitle(QStringLiteral(APP_DISPLAY_NAME) + QLatin1String(" ") + QLatin1String(PROJECT_VERSION));

    /* Help and autostart entries added at runtime */
    this->actionHelp = new QAction(T("Справка"), this);
    this->actionHelp->setShortcut(QKeySequence::HelpContents);
    ui->menuHelp->insertAction(ui->menuHelp->actions().isEmpty() ? nullptr : ui->menuHelp->actions().first(), this->actionHelp);
    connect(this->actionHelp, &QAction::triggered, this, &MainWindow::on_help_triggered);
    /* Проверка обновлений: пункт меню и тихая проверка при запуске. */
    this->actionCheckUpdates = new QAction(T("Проверить обновления…"), this);
    ui->menuHelp->insertAction(ui->actionAbout ? ui->actionAbout : nullptr, this->actionCheckUpdates);
    connect(this->actionCheckUpdates, &QAction::triggered, this, [this]() {
        m_manualUpdateCheck = true;
        if (statusDetail) statusDetail->setText(T("Проверяем обновления…"));
        if (m_updater) m_updater->check();
    });
    m_updater = new Updater(this);
    connect(m_updater, &Updater::checked, this,
        [this](bool available, const QString& version, const QUrl& page,
               const QUrl& file, const QString& error) {
            const bool manual = std::exchange(m_manualUpdateCheck, false);
            if (!error.isEmpty()) {
                Logger::instance().addMessage(T("Проверка обновлений: %1").arg(error));
                if (manual)
                    QMessageBox::information(this, T("Обновления"),
                        T("Не удалось проверить обновления: %1").arg(error));
                return;
            }
            if (available) {
                Logger::instance().addMessage(T("Доступна новая версия: %1").arg(version));
                QMessageBox box(this);
                box.setWindowTitle(T("Обновления"));
                box.setText(T("Доступна версия %1 (у вас %2).")
                                .arg(version, QStringLiteral(PROJECT_VERSION)));
                box.setInformativeText(T("Установить сейчас? Программа закроется, "
                                         "установит обновление и запустится снова."));
                QPushButton* installNow = box.addButton(T("Установить"), QMessageBox::AcceptRole);
                QPushButton* openPage = box.addButton(T("Страница релиза"), QMessageBox::ActionRole);
                box.addButton(T("Позже"), QMessageBox::RejectRole);
                box.exec();
                if (box.clickedButton() == installNow && file.isValid()) {
                    if (statusDetail) statusDetail->setText(T("Скачиваем обновление…"));
                    m_updater->installUpdate(file);
                } else if (box.clickedButton() == openPage) {
                    if (page.isValid()) QDesktopServices::openUrl(page);
                }
            } else {
                Logger::instance().addMessage(T("Обновлений нет (версия %1 — последняя)")
                                                  .arg(QStringLiteral(PROJECT_VERSION)));
                if (manual)
                    QMessageBox::information(this, T("Обновления"),
                        T("Установлена последняя версия: %1").arg(QStringLiteral(PROJECT_VERSION)));
                if (statusDetail && m_manualUpdateCheck == false) statusDetail->clear();
            }
        });
    connect(m_updater, &Updater::downloadProgress, this,
        [this](qint64 received, qint64 total) {
            if (!statusDetail || total <= 0) return;
            statusDetail->setText(T("Скачиваем обновление: %1%")
                                      .arg(static_cast<int>(received * 100 / total)));
        });
    connect(m_updater, &Updater::installStarted, this, [this]() {
        Logger::instance().addMessage(QStringLiteral("UPDATE: installer started, quitting"));
        /* Закрываемся штатно: маршруты и DNS снимаются, установщик ставит
         * новую версию и запускает её заново. */
        requestQuit();
    });
    connect(m_updater, &Updater::installFailed, this, [this](const QString& error) {
        Logger::instance().addMessage(T("Не удалось установить обновление: %1").arg(error));
        QMessageBox::warning(this, T("Обновления"),
            T("Не удалось установить обновление: %1").arg(error));
    });
#ifdef Q_OS_MACOS
    /* При старте гасим осиротевшие сессии openconnect от прошлых запусков и
     * прежних версий: иначе сервер видит несколько сессий под одним
     * сертификатом и отклоняет новую («Cookie is not acceptable»). */
    QTimer::singleShot(800, this, [this]() {
        const QString reply = helperVpnRequest({ QStringLiteral("CLEANUP_VPN") });
        const QString trimmed = reply.trimmed();
        if (!trimmed.isEmpty())
            Logger::instance().addMessage(T("Уборка прежних сессий: %1").arg(trimmed));
    });
#endif
    /* Тихая проверка через 5 секунд после запуска, чтобы не мешать подключению. */
    QTimer::singleShot(5000, this, [this]() { if (m_updater) m_updater->check(); });


    this->actionAutostart = new QAction(T("Запускать при входе в систему"), this);
    this->actionAutostart->setCheckable(true);
    this->actionAutostart->setChecked(this->autostart_enabled());
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), this->actionAutostart);
    connect(this->actionAutostart, &QAction::toggled, this, &MainWindow::on_autostart_toggled);
    /* Если автозапуск включён, перезаписываем команду текущим путём: раньше
     * там мог остаться путь к другой сборке, и стартовало чужое приложение. */
    /* Запись автозапуска могла остаться от другой сборки (чужой путь).
     * Перезаписываем её текущим путём, но НЕ в конструкторе: модальное окно
     * до показа главного окна роняло программу. Делаем после старта цикла. */
    startVpnControlChannel();
    ensureLaunchTask();
    startupNetworkRepair();
    QTimer::singleShot(1500, this, [this]() {
        if (this->actionAutostart && this->actionAutostart->isChecked()) {
            this->on_autostart_toggled(true);
#ifdef Q_OS_WIN
            /* Проверяем, не отключил ли Windows автозапуск сам (Диспетчер задач →
             * Автозагрузка). Если отключён — включаем обратно и пишем в журнал:
             * иначе программа не поднимается после входа в систему. */
            const QString runKey = QStringLiteral(
                "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
            QSettings run(runKey, QSettings::NativeFormat);
            const QString command = run.value(QStringLiteral("NeoRoute VPN")).toString();
            QSettings approved(QStringLiteral(
                "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\"
                "Explorer\\StartupApproved\\Run"), QSettings::NativeFormat);
            QByteArray state = approved.value(QStringLiteral("NeoRoute VPN")).toByteArray();
            Logger::instance().addMessage(T("Автозапуск: %1").arg(
                command.isEmpty() ? T("запись отсутствует") : command));
            if (!state.isEmpty() && state.size() >= 1 && state.at(0) == char(0x03)) {
                QByteArray fixed(12, 0);
                fixed[0] = char(0x02);
                approved.setValue(QStringLiteral("NeoRoute VPN"), fixed);
                approved.sync();
                Logger::instance().addMessage(T("Автозапуск был отключён Windows — включён заново"));
            }
#endif
        }
    });

    this->actionConnectOnStart = new QAction(T("Подключаться при запуске"), this);
    this->actionConnectOnStart->setCheckable(true);
    {
        OcSettings startupSettings;
        this->actionConnectOnStart->setChecked(startupSettings.value("Settings/connectOnStart", true).toBool());
    }
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), this->actionConnectOnStart);
    connect(this->actionConnectOnStart, &QAction::toggled, this, [this](bool checked) {
        OcSettings startupSettings;
        startupSettings.setValue("Settings/connectOnStart", checked);
        /* keep the autostart entry in sync */
        this->on_autostart_toggled(this->actionAutostart->isChecked());
    });
    actionUpdateCatalog = new QAction(T("Обновить каталог RockBlack…"), this);
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), actionUpdateCatalog);
    connect(actionUpdateCatalog, &QAction::triggered, this, [this]() {
        if (catalogJob) return;
        auto* job = new QProcess(this);
        catalogJob = job;
        actionUpdateCatalog->setEnabled(false);
        if (statusDetail && !changesPending) statusDetail->setText(T("Обновляем каталог RockBlack…"));
        auto finish = [this, job](bool success) {
            if (catalogJob != job) return;
            catalogJob = nullptr;
            job->deleteLater();
            actionUpdateCatalog->setEnabled(true);
            if (statusDetail && !changesPending) statusDetail->setText(success
                ? T("Каталог RockBlack обновлён. Откройте каталог, чтобы увидеть изменения.")
                : T("Не удалось обновить RockBlack. Проверьте журнал; сохранённые правила не менялись."));
        };
        connect(job, &QProcess::finished, this, [finish](int code, QProcess::ExitStatus status) {
            finish(status == QProcess::NormalExit && code == 0);
        });
        connect(job, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) finish(false);
        });
        job->start(QCoreApplication::applicationFilePath(), {QStringLiteral("--update-rockblack")});
    });
#ifdef Q_OS_WIN
    /* Только Windows: здесь это переключение DNS адаптера.
     * На macOS именами занимаются файлы /etc/resolver и локальный резолвер,
     * а Cloudflare DoH в РФ заблокирован — пункт там не нужен. */
    this->actionDoh = new QAction(T("Разрешать имена через DNS-over-HTTPS"), this);
    this->actionDoh->setCheckable(true);
    this->actionDoh->setToolTip(T("Меняет DNS физического адаптера на время подключения, только если Windows подтверждает безопасную настройку DoH."));
    {
        OcSettings dohSettings;
        this->actionDoh->setChecked(dohSettings.value(QStringLiteral("Settings/useDoh"), false).toBool());
    }
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), this->actionDoh);
    connect(this->actionDoh, &QAction::toggled, this, [this](bool checked) {
        OcSettings dohSettings;
        dohSettings.setValue(QStringLiteral("Settings/useDoh"), checked);
        dohSettings.sync();
        if (connectionState == STATUS_CONNECTED) apply_doh_dns(checked);
    });
#endif

    /* Язык интерфейса: список строится по файлам в каталоге translations. */
    languageMenu = new QMenu(T("Язык"), this);
    auto* languageGroup = new QActionGroup(this);
    languageGroup->setExclusive(true);
    {
        OcSettings languageSettings;
        const QString saved = languageSettings.value(QStringLiteral("Settings/language")).toString();
        auto addLanguage = [&](const QString& code, const QString& title) {
            auto* action = languageMenu->addAction(title);
            action->setCheckable(true);
            action->setChecked(saved == code);
            languageGroup->addAction(action);
            connect(action, &QAction::triggered, this, [this, code]() {
                OcSettings settings;
                settings.setValue(QStringLiteral("Settings/language"), code);
                settings.sync();
                /* Применяем НЕ здесь: пока меню открыто, Qt крутит свой цикл
                 * событий, и любая перерисовка идёт внутри него — это и роняло
                 * программу. Запоминаем выбор и применяем, когда окно снова
                 * получит фокус (меню к тому моменту уже закрыто). */
                m_pendingLanguageCode = code;
                Logger::instance().addMessage(QStringLiteral("LANG: choice stored, waiting for menu to close"));
                pollPendingLanguage(0);
            });
        };
        addLanguage(QString(), T("По языку системы"));
        /* Первый пункт подменю — «по языку системы»: запоминаем, чтобы
         * переводить его при смене языка (он создан в коде). */
        if (!languageMenu->actions().isEmpty())
            m_systemLanguageAction = languageMenu->actions().constLast();
        languageMenu->addSeparator();
        for (const QString& code : Translations::available())
            addLanguage(code, Translations::displayName(code));
        if (languageMenu->actions().size() <= 2)
            languageMenu->addAction(T("Файлы переводов не найдены"))->setEnabled(false);
    }
    ui->menuSettings->insertMenu(
        ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(),
        languageMenu);

    actionRestartRouting = new QAction(T("Перезапустить маршрутизацию"), this);
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), actionRestartRouting);
    connect(actionRestartRouting, &QAction::triggered, this, &MainWindow::restart_routing);

    actionDiagnostics = new QAction(T("Диагностика маршрутизации…"), this);
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), actionDiagnostics);
    connect(actionDiagnostics, &QAction::triggered, this, &MainWindow::show_route_diagnostics);

    actionRestoreNetwork = new QAction(T("Восстановить сеть"), this);
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(),
                                   actionRestoreNetwork);
    connect(actionRestoreNetwork, &QAction::triggered, this, &MainWindow::networkRecovery);

    actionOpenCatalog = new QAction(T("Открыть папку каталога"), this);
    ui->menuSettings->insertAction(ui->menuSettings->actions().isEmpty() ? nullptr : ui->menuSettings->actions().first(), actionOpenCatalog);
    connect(actionOpenCatalog, &QAction::triggered, this, []() {
        QDesktopServices::openUrl(QUrl::fromLocalFile(CatalogStore::data_dir()));
    });

    if (QFileInfo::exists(dnsJournalPath())) {
        dnsRestoreNeeded = true;
        QTimer::singleShot(0, this, [this]() { apply_doh_dns(false); });
    } else {
        OcSettings settings;
        if (settings.value(QStringLiteral("Settings/dohApplied"), false).toBool()) {
            Logger::instance().addMessage(T("Предыдущая версия могла оставить DNS изменённым. Проверьте автоматическое получение DNS в Windows; прежний режим не был сохранён."));
        }
    }

    this->setup_modern_layout();
    CatalogStore::ensure_seeded();
    updateProfileUi();
    updateRoutingSummary();
    m_appWindowStateMachine->start();
}

MainWindow::~MainWindow()
{
    // Normal close is asynchronous and reaches here only after worker teardown.
    if (futureWatcher.isRunning() && cmd_fd != INVALID_SOCKET) {
        const char cancel = OC_CMD_CANCEL;
        pipe_write(cmd_fd, &cancel, 1);
        futureWatcher.waitForFinished();
    }
    if (dns_helper) {
        stop_dns_helper();
        dns_helper->disconnect(this);
        if (!dns_helper->waitForFinished(3000)) dns_helper->kill();
    }
    delete dnsWork;
    delete routeWork;
    writeSettings();
    delete ui;
}

void MainWindow::vpn_status_changed(int connected, QString& dns, QString& ip, QString& ip6, QString& cstp_cipher, QString& dtls_cipher)
{
    if (connected == STATUS_CONNECTED) emit vpn_ready_sig(dns, ip, ip6, cstp_cipher, dtls_cipher);
}

QString MainWindow::normalize_byte_size(uint64_t bytes)
{
    const unsigned unit = 1024; // TODO: add support for SI units? (optional)
    if (bytes < unit) {
        return QString("%1 B").arg(QString::number(bytes));
    }
    const int exp = static_cast<int>(std::log(bytes) / std::log(unit));
    static const char suffixChar[] = "KMGTPE";
    return QString("%1 %2B").arg(QString::number(bytes / std::pow(unit, exp), 'f', 3)).arg(suffixChar[exp - 1]);
}

void MainWindow::statsChanged(QString tx, QString rx, QString dtls)
{
    ui->downloadLabel->setText(rx);
    ui->uploadLabel->setText(tx);
    ui->cipherDTLSLabel->setText(dtls);
}

void MainWindow::updateStats(const struct oc_stats* stats, QString dtls)
{
    emit stats_changed_sig(
        normalize_byte_size(stats->tx_bytes),
        normalize_byte_size(stats->rx_bytes),
        dtls);
}

namespace {
QString profileKey(const QString& name, const QString& field)
{
    return QStringLiteral("server:") + name + QLatin1Char('/') + field;
}

QString routingDescription(int splitMode)
{
    const auto mode = SplitRules::mode_from_int(splitMode);
    if (mode == SplitRules::Mode::Include) return T("Только выбранные ресурсы");
    if (mode == SplitRules::Mode::Exclude) return T("Всё, кроме выбранных ресурсов");
    return T("Весь трафик · с исключениями сервера");
}
}

/* Разовая чистка уже установленных профилей: порно-домены и слишком широкие
 * сети (решение владельца и правило редактора) удаляются при запуске, чтобы
 * старые профили пришли к той же политике, что и загрузка списков. */
void MainWindow::sanitize_installed_profiles()
{
    OcSettings settings;
    int profilesChanged = 0;
    for (const QString& group : settings.childGroups()) {
        if (!group.startsWith(QStringLiteral("server:"))) continue;
        const QString label = group.mid(7);
        const QString domainsText = settings.value(group + QStringLiteral("/split-domains")).toString();
        const QString netsText = settings.value(group + QStringLiteral("/split-nets")).toString();
        const bool crlf = domainsText.contains(QStringLiteral("\r\n"));
        const QString sep = crlf ? QStringLiteral("\r\n") : QStringLiteral("\n");
        int removedDomains = 0;
        int removedNets = 0;
        QString newDomains = domainsText;
        if (!domainsText.isEmpty()) {
            QStringList list = domainsText.split(QStringLiteral("\n"), Qt::SkipEmptyParts);
            QStringList keep;
            for (const QString& entry : list) {
                const QString trimmed = entry.trimmed();
                if (!trimmed.isEmpty() && SplitRules::is_adult_domain(SplitRules::canonical_domain(trimmed))) {
                    ++removedDomains;
                } else {
                    keep << entry;
                }
            }
            if (removedDomains > 0) newDomains = keep.join(sep);
        }
        QString newNets = netsText;
        if (!netsText.isEmpty()) {
            QStringList list = netsText.split(QStringLiteral("\n"), Qt::SkipEmptyParts);
            QStringList keep;
            for (const QString& entry : list) {
                const QString trimmed = entry.trimmed();
                if (!trimmed.isEmpty() && SplitRules::is_broad_network(SplitRules::canonical_network(trimmed, true))) {
                    ++removedNets;
                } else {
                    keep << entry;
                }
            }
            if (removedNets > 0) newNets = keep.join(sep);
        }
        if (removedDomains > 0 || removedNets > 0) {
            if (removedDomains > 0)
                settings.setValue(group + QStringLiteral("/split-domains"), newDomains);
            if (removedNets > 0)
                settings.setValue(group + QStringLiteral("/split-nets"), newNets);
            Logger::instance().addMessage(T("Чистка профиля «%1»: удалено порно-доменов %2, широких сетей %3")
                .arg(label).arg(removedDomains).arg(removedNets));
            ++profilesChanged;
        }
    }
    if (profilesChanged > 0) {
        settings.sync();
        Logger::instance().addMessage(T("Очистка установленных профилей завершена: изменено %1")
            .arg(profilesChanged));
    }
}

void MainWindow::reload_settings()
{
    OcSettings settings;
    const QString previous = ui->serverList->currentText();
    const QSignalBlocker block(ui->serverList);
    ui->serverList->clear();
    if (m_trayIcon) m_trayIconMenuConnections->clear();
    for (const auto& group : settings.childGroups()) {
        if (!group.startsWith(QStringLiteral("server:")) || !settings.contains(group + QStringLiteral("/server"))) continue;
        const QString name = group.mid(7);
        ui->serverList->addItem(name);
        if (m_trayIcon) {
            QAction* action = m_trayIconMenuConnections->addAction(name);
            connect(action, &QAction::triggered, this, [this, name]() {
                if (connectionState != STATUS_DISCONNECTED) return;
                ui->serverList->setCurrentText(name);
                on_connectClicked();
            });
        }
    }
    const QString fallback = settings.value(QStringLiteral("Profiles/currentLabel")).toString();
    int index = ui->serverList->findText(previous.isEmpty() ? fallback : previous, Qt::MatchFixedString | Qt::MatchCaseSensitive);
    if (index < 0 && previous.isEmpty() && fallback.isEmpty()) {
        const int legacy = settings.value(QStringLiteral("Profiles/currentIndex"), -1).toInt();
        if (legacy >= 0 && legacy < ui->serverList->count()) index = legacy;
    }
    if (index >= 0) ui->serverList->setCurrentIndex(index);
    rebuildProfileSwitchMenu();
    updateProfileUi();
    updateRoutingSummary();
}

QString MainWindow::profileForStartup() const
{
    OcSettings settings;
    if (settings.contains(QStringLiteral("Profiles/startupId"))) {
        const QString id = settings.value(QStringLiteral("Profiles/startupId")).toString();
        if (id.isEmpty()) return {};
        for (int i = 0; i < ui->serverList->count(); ++i) {
            const QString name = ui->serverList->itemText(i);
            if (settings.value(profileKey(name, QStringLiteral("neoroute-id"))).toString() == id) return name;
        }
        return {};
    }
    return ui->serverList->currentIndex() >= 0 ? ui->serverList->itemText(ui->serverList->currentIndex()) : QString();
}

void MainWindow::rememberStartupProfile()
{
    const int index = ui->serverList->currentIndex();
    if (index < 0 || ui->serverList->itemText(index) != ui->serverList->currentText()) return;
    OcSettings settings;
    if (!actionDefaultProfile->isChecked()) {
        settings.setValue(QStringLiteral("Profiles/startupId"), QString());
    } else {
        const QString key = profileKey(ui->serverList->itemText(index), QStringLiteral("neoroute-id"));
        QString id = settings.value(key).toString();
        if (id.isEmpty()) {
            id = QUuid::createUuid().toString(QUuid::WithoutBraces);
            settings.setValue(key, id);
        }
        settings.setValue(QStringLiteral("Profiles/startupId"), id);
    }
    settings.sync();
    updateProfileUi();
}

void MainWindow::updateProfileUi()
{
    const bool idle = connectionState == STATUS_DISCONNECTED && !quitting;
    const bool selected = ui->serverList->currentIndex() >= 0
        && ui->serverList->itemText(ui->serverList->currentIndex()) == ui->serverList->currentText();
    ui->serverList->setEnabled(idle);
    if (profileSwitchMenu) profileSwitchMenu->setEnabled(idle);
    ui->actionEditSelectedProfile->setEnabled(selected && !quitting
        && (idle || connectionState == STATUS_CONNECTED));
    ui->actionRemoveSelectedProfile->setEnabled(idle && selected);
    if (actionRenameProfile) actionRenameProfile->setEnabled(idle && selected);
    if (actionDuplicateProfile) actionDuplicateProfile->setEnabled(idle && selected);
    ui->actionNewProfile->setEnabled(idle);
    ui->actionNewProfileAdvanced->setEnabled(idle);
    ui->connectionButton->setEnabled(!quitting && (idle ? !ui->serverList->currentText().trimmed().isEmpty()
                                                      : connectionState != STATUS_DISCONNECTING));
    if (actionDefaultProfile) {
        const QSignalBlocker block(actionDefaultProfile);
        actionDefaultProfile->setEnabled(idle && selected);
        actionDefaultProfile->setChecked(selected && profileForStartup() == ui->serverList->currentText());
    }
    if (m_trayIcon) {
        m_trayIconMenuConnections->setEnabled(idle && ui->serverList->count() > 0);
        m_disconnectAction->setEnabled(!quitting && (connectionState == STATUS_CONNECTED || connectionState == STATUS_CONNECTING));
    }
}



/* Небольшая иконка «ползунки» для кнопки правил: рисуем сами, чтобы не
 * тащить ресурсы и корректно смотреться в светлой и тёмной теме. */
static QIcon tunnelRulesIcon(const QWidget* w)
{
    const int size = 16;
    QPixmap pm(size, size);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QColor color = w ? w->palette().color(QPalette::ButtonText) : QColor(0x33, 0x33, 0x33);
    QPen pen(color, 1.4);
    pen.setCapStyle(Qt::RoundCap);
    p.setPen(pen);
    const int xs[3] = {3, 13, 3};
    const int ys[3] = {4, 8, 12};
    const int knob[3] = {10, 6, 9};
    for (int i = 0; i < 3; ++i) {
        p.drawLine(2, ys[i], 14, ys[i]);
        p.setBrush(color);
        p.drawEllipse(QRectF(knob[i] - 1.9, ys[i] - 1.9, 3.8, 3.8));
    }
    p.end();
    Q_UNUSED(xs);
    return QIcon(pm);
}


/* Список профилей для быстрого переключения: «Профили → Переключить профиль».
 * Раньше выбор был только в выпадающем поле «Сервер», которое выглядит как
 * строка ввода. */
void MainWindow::rebuildProfileSwitchMenu()
{
    if (!profileSwitchMenu) return;
    profileSwitchMenu->clear();
    const bool idle = connectionState == STATUS_DISCONNECTED && !quitting;
    profileSwitchMenu->setEnabled(idle);
    if (ui->serverList->count() == 0) {
        profileSwitchMenu->addAction(T("Нет профилей"))->setEnabled(false);
        return;
    }
    for (int i = 0; i < ui->serverList->count(); ++i) {
        const QString name = ui->serverList->itemText(i);
        QAction* action = profileSwitchMenu->addAction(name);
        action->setCheckable(true);
        action->setChecked(i == ui->serverList->currentIndex());
        connect(action, &QAction::triggered, this, [this, name]() {
            if (connectionState != STATUS_DISCONNECTED) return;
            const int index = ui->serverList->findText(name);
            if (index >= 0) ui->serverList->setCurrentIndex(index);
            else ui->serverList->setCurrentText(name);
            updateProfileUi();
            updateRoutingSummary();
        });
    }
}

void MainWindow::open_tunnel_rules()
{
    const QString name = ui->serverList->currentText();
    if (name.isEmpty()) {
        QMessageBox::information(this, T("Правила туннеля"),
                                 T("Сначала выберите профиль сервера."));
        return;
    }
    OcSettings settings;
    SplitRulesDialog dlg(settings.value(profileKey(name, QStringLiteral("split-mode")), 0).toInt(),
                         settings.value(profileKey(name, QStringLiteral("split-nets"))).toString(),
                         settings.value(profileKey(name, QStringLiteral("split-domains"))).toString(),
                         settings.value(profileKey(name, QStringLiteral("split-watch-dns")), false).toBool(),
                         settings.value(profileKey(name, QStringLiteral("split-list-urls"))).toString(),
                         settings.value(profileKey(name, QStringLiteral("split-lists-auto")), false).toBool(),
                         this);
    if (dlg.exec() != QDialog::Accepted) return;
    settings.setValue(profileKey(name, QStringLiteral("split-mode")), dlg.get_mode());
    settings.setValue(profileKey(name, QStringLiteral("split-nets")), dlg.get_nets());
    settings.setValue(profileKey(name, QStringLiteral("split-domains")), dlg.get_domains());
    settings.setValue(profileKey(name, QStringLiteral("split-watch-dns")), dlg.get_watch_dns());
    settings.setValue(profileKey(name, QStringLiteral("split-list-urls")), dlg.get_list_urls());
    settings.setValue(profileKey(name, QStringLiteral("split-lists-auto")), dlg.get_lists_auto());
    settings.sync();
    updateRoutingSummary();
    Logger::instance().addMessage(T("Правила туннеля обновлены: %1").arg(name));
    if (connectionState != STATUS_DISCONNECTED && statusDetail)
        statusDetail->setText(T("Правила сохранены. Они применятся при следующем подключении."));
}

void MainWindow::updateRoutingSummary()
{
    if (!routeSummary) return;
    if (connectionState != STATUS_DISCONNECTED && !activeRoutingSummary.isEmpty()) {
        /* Текст собираем заново: сохранённая строка составлена на том языке,
         * который был при подключении, и после смены языка не обновлялась. */
        routeSummary->setText(activeSplitMode >= 0
            ? routingDescription(activeSplitMode)
            : activeRoutingSummary);
        return;
    }
    // A summary only needs metadata. StoredServer::load() may prompt for
    // Keychain access (e.g. after re-signing) before the window is shown.
    const QString name = ui->serverList->currentText();
    OcSettings settings;
    const bool saved = !name.isEmpty() && !settings.value(profileKey(name, QStringLiteral("server"))).toString().isEmpty();
    routeSummary->setText(saved
        ? routingDescription(settings.value(profileKey(name, QStringLiteral("split-mode")), 0).toInt())
        : T("Выберите или создайте профиль"));
}

void MainWindow::changeStatus(int value)
{
    connectionState = static_cast<status_t>(value);
    QString label;
    QString state;
    QString color;
    QString trayMessage;
    QString button;
    switch (connectionState) {
    case STATUS_CONNECTING:
        label = T("Подключение…"); state = QStringLiteral("busy"); color = QStringLiteral("#a15c08");
        button = T("Отмена"); trayMessage = T("Подключение к %1").arg(activeProfile);
        if (statusDetail) statusDetail->setText(T("Устанавливаем соединение и настраиваем маршруты."));
        break;
    case STATUS_CONNECTED:
        label = T("Подключено"); state = QStringLiteral("on"); color = QStringLiteral("#15803d");
        button = T("Отключить"); trayMessage = T("Подключено к %1").arg(activeProfile);
        startup_connect = false;
        ui->ipV4Label->setText(ip);
        ui->ipV6Label->setText(ip6);
        ui->dnsLabel->setText(dns);
        ui->cipherCSTPLabel->setText(cstp_cipher);
        ui->cipherDTLSLabel->setText(dtls_cipher);
        if (statusDetail) statusDetail->clear();
        routeWatchdog->start();
        start_dns_helper();
        /* DoH не применяем автоматически при подключении: смена системного
         * DNS вместе с туннелем рвала рабочие соединения. Только явное
         * переключение галочки пользователем. */
        dnsWanted = false;
#ifdef Q_OS_WIN
        /* Статистика байтов идёт через командный канал openconnect — он есть
         * только у внутрипроцессного (Windows) сценария. На macOS openconnect
         * работает как CLI-процесс под хелпером. */
        timer->start(UPDATE_TIMER);
#endif
        if (minimize_on_connect) {
            if (m_trayIcon) { hide(); m_trayIcon->showMessage(T("Подключено"), trayMessage); }
            else setWindowState(Qt::WindowMinimized);
        }
        break;
    case STATUS_DISCONNECTING:
        label = pendingReconnect.isEmpty() ? T("Отключение…") : T("Переподключение…");
        state = QStringLiteral("busy"); color = QStringLiteral("#a15c08"); button = T("Подключить");
        trayMessage = label;
        if (statusDetail) statusDetail->setText(T("Завершаем сессию и убираем её маршруты."));
        break;
    case STATUS_DISCONNECTED: {
        label = T("Отключено"); state = QStringLiteral("off"); color = QStringLiteral("#64748b");
        button = T("Подключить"); trayMessage = label;
        const QString dash = QStringLiteral("—");
        for (auto* detail : {ui->ipV4Label, ui->ipV6Label, ui->dnsLabel, ui->cipherCSTPLabel,
                             ui->cipherDTLSLabel, ui->downloadLabel, ui->uploadLabel}) detail->setText(dash);
        break;
    }
    }
    ui->iconLabel->setPixmap(make_status_badge(QColor(color)));
    if (statusLabel) {
        statusLabel->setText(label);
        statusLabel->setProperty("state", state);
        statusLabel->style()->unpolish(statusLabel);
        statusLabel->style()->polish(statusLabel);
    }
    ui->connectionButton->setText(button);
    ui->connectionButton->setIcon(QIcon(connectionState == STATUS_DISCONNECTED
        ? QStringLiteral(":/images/network-wired.png") : QStringLiteral(":/images/process-stop.png")));
    if (m_trayIcon) {
        /* Заметные иконки: цветной круг с белым символом виден и на тёмной,
         * и на светлой панели задач. */
        m_trayIcon->setIcon(QIcon(connectionState == STATUS_CONNECTED
            ? QStringLiteral(":/images/tray-on.png") : QStringLiteral(":/images/tray-off.png")));
        m_trayIcon->setToolTip(trayMessage);
    }
    updateProfileUi();
    updateRoutingSummary();
}

static VpnSessionResult main_loop(VpnInfo* raw, MainWindow*)
{
    const std::unique_ptr<VpnInfo> vpn(raw);
    if (vpn->connect() != 0) {
        const bool rejected = vpn->certificateRejected();
        return {vpn->last_err, vpn->transientConnectFailure(), rejected,
                rejected ? vpn->rejected_cert_hash : QString()};
    }
    vpn->mainloop();
    return {vpn->tunnelReady() ? QString() : vpn->last_err, false, false, QString()};
}

void MainWindow::on_disconnectClicked()
{
    startup_connect = false;
    pendingReconnect.clear();
    disconnectSession();
}

void MainWindow::disconnectSession()
{
    if (connectionState == STATUS_DISCONNECTED || connectionState == STATUS_DISCONNECTING) return;
#ifdef Q_OS_MACOS
    if (!helperVpnSession.isEmpty()) {
        changeStatus(STATUS_DISCONNECTING);
        timer->stop();
        routeWatchdog->stop();
        stopSplitDns();
        helperVpnRequest(QStringList{
            QStringLiteral("STOP_VPN"), helperVpnSession, QStringLiteral("GO")});
        /* openconnect по SIGTERM сам зовёт скрипт с reason=disconnect — ждём. */
        for (int i = 0; i < 16; ++i) {
            const QString st = helperVpnRequest(QStringList{
                QStringLiteral("VPN_STATUS"), helperVpnSession, QStringLiteral("GO")});
            if (!st.contains(QStringLiteral("running"))) break;
            QThread::msleep(500);
        }
        helperVpnSession.clear();
        if (helperVpnTimer) helperVpnTimer->stop();
        workerDone = true;
        completeDisconnect();
        return;
    }
#endif
    changeStatus(STATUS_DISCONNECTING);
    timer->stop();
    routeWatchdog->stop();
    cancel_route_setup();
    stop_dns_helper();
    if (cmd_fd != INVALID_SOCKET) {
        const char cancel = OC_CMD_CANCEL;
        if (pipe_write(cmd_fd, &cancel, 1) < 0)
            Logger::instance().addMessage(T("Не удалось послать команду отключения (%1)").arg(net_errno));
        cmd_fd = INVALID_SOCKET;
    }
    completeDisconnect();
}

void MainWindow::onSessionFinished()
{
    const auto result = futureWatcher.result();
    const bool requested = connectionState == STATUS_DISCONNECTING;
    workerDone = true;
    cmd_fd = INVALID_SOCKET;
    timer->stop();
    if (!requested) {
        if (startupAttempt && startup_connect && result.transient && startup_attempts < 6) {
            if (statusDetail) statusDetail->setText(T("Сеть недоступна. Повторим подключение."));
            const int delay = qMin(30000, 3000 * (1 << qMin(startup_attempts - 1, 4)));
            QTimer::singleShot(delay, this, &MainWindow::try_startup_connect);
        } else {
            startup_connect = false;
            if (statusDetail) statusDetail->setText(result.error.isEmpty() ? T("Сессия завершена.") : result.error);
        }
        if (!result.error.isEmpty()) Logger::instance().addMessage(result.error);

        /* Сертификат не подтверждён: показываем отпечаток и просим решение.
         * Согласие сохраняется только для этого профиля. */
        if (result.certRejected && !result.certHash.isEmpty()) {
            const QString profile = activeProfile;
            QMessageBox box(QMessageBox::Warning, T("Сертификат сервера"),
                T("Сертификат сервера «%1» не подтверждён доверенным центром.\n\n"
                   "Если вы доверяете этому серверу, его отпечаток можно закрепить "
                   "за профилем — тогда следующие подключения будут приниматься "
                   "только с этим сертификатом.").arg(profile), QMessageBox::NoButton, this);
            box.setInformativeText(T("Отпечаток: %1").arg(result.certHash) + QLatin1Char('\n')
                                   + (statusDetail ? statusDetail->text() : QString()));
            auto* trust = box.addButton(T("Доверять и подключиться"), QMessageBox::AcceptRole);
            box.addButton(T("Не доверять"), QMessageBox::RejectRole);
            box.setDefaultButton(trust);
            box.exec();
            if (box.clickedButton() == trust) {
                OcSettings settings;
                settings.setValue(QStringLiteral("server:") + profile + QStringLiteral("/neoroute-pin"),
                                  result.certHash);
                settings.sync();
                Logger::instance().addMessage(T("Отпечаток сервера закреплён для профиля %1").arg(profile));
                if (!quitting) {
                    QTimer::singleShot(500, this, [this, profile]() {
                        if (connectionState != STATUS_DISCONNECTED || !workerDone) return;
                        const int index = ui->serverList->findText(profile, Qt::MatchFixedString | Qt::MatchCaseSensitive);
                        if (index >= 0) {
                            ui->serverList->setCurrentIndex(index);
                            beginConnect();
                        }
                    });
                }
            }
        }
        if (dns_helper) {
            const QString detail = statusDetail ? statusDetail->text() : QString();
            changeStatus(STATUS_DISCONNECTING);
            if (statusDetail) statusDetail->setText(detail);
        }
    }
    routeWatchdog->stop();
    stop_dns_helper();
    completeDisconnect();
}

void MainWindow::completeDisconnect()
{
    if (!workerDone || dns_helper) return;
    dnsWanted = false;
    if (systemDnsJob) return;
    /* Если восстановление уже отложено (DNS изменила другая программа),
     * повторять его в этом же завершении нельзя — иначе бесконечный цикл
     * «job → отложено → completeDisconnect → job». */
    if (dnsRestoreNeeded && !dnsCleanupFailed && !dnsRestoreDeferred) {
        apply_doh_dns(false);
        if (systemDnsJob) return;
    }
    /* DNS возвращён системе — теперь можно гасить локальный резолвер. */
    stopSplitDns();
    delete std::exchange(routeWork, nullptr);
    routeSession.clear();
    routeContextPath.clear();
    routeDomains.clear();
    routeWatchDns = false;
    helperRestartRequested = false;
    activeProfile.clear();
    activeRoutingSummary.clear();
    activeSplitMode = -1;
    changesPending = false;
    if (connectionState == STATUS_DISCONNECTING && statusDetail
        && statusDetail->text() == T("Завершаем сессию и убираем её маршруты.")) statusDetail->clear();
    const QString next = std::exchange(pendingReconnect, QString());
    changeStatus(STATUS_DISCONNECTED);
    if (m_releaseSocket) {
        m_releaseSocket->write("RELEASED\n");
        m_releaseSocket->flush();
        m_releaseSocket->disconnectFromServer();
        m_releaseSocket->deleteLater();
        m_releaseSocket = nullptr;
    }
    if (quitting) {
        emit readyToShutdown();
        qApp->quit();
    } else if (!next.isEmpty()) {
        const int index = ui->serverList->findText(next, Qt::MatchFixedString | Qt::MatchCaseSensitive);
        if (index < 0) {
            if (statusDetail) statusDetail->setText(T("Сохранённый профиль для переподключения не найден."));
            return;
        }
        ui->serverList->setCurrentIndex(index);
        Logger::instance().addMessage(T("Переподключение для применения настроек"));
        beginConnect();
    }
}

void MainWindow::on_connectClicked()
{
    if (connectionState != STATUS_DISCONNECTED || quitting) return;
    startup_connect = false;
    beginConnect();
}

void MainWindow::beginConnect()
{
    if (connectionState != STATUS_DISCONNECTED || !workerDone || quitting || systemDnsJob) {
        Logger::instance().addMessage(T("beginConnect: пропуск (state=%1 workerDone=%2 quitting=%3 dnsJob=%4)")
            .arg(static_cast<int>(connectionState)).arg(workerDone).arg(quitting)
            .arg(systemDnsJob ? 1 : 0));
        return;
    }
    Logger::instance().addMessage(T("beginConnect: старт подключения"));
    /* Если VPN держит другая сессия Windows — просим освободить его штатно,
     * а при отсутствии ответа забираем принудительно (см. takeover). */
    if (!m_releaseChecked) {
        m_releaseChecked = true;
        beginConnectAfterRelease();
    }
    VpnInfo* vpninfo = nullptr;
    StoredServer* ss = nullptr;
    QFuture<VpnSessionResult> future;
    QString name, url;
    QList<QNetworkProxy> proxies;
    QUrl turl;
    QNetworkProxyQuery query;
    int rval;

    if (this->cmd_fd != INVALID_SOCKET) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Предыдущий экземпляр VPN ещё работает (сокет активен)"));
        return;
    }

    if (this->futureWatcher.isRunning() == true) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Предыдущий экземпляр VPN ещё работает"));
        return;
    }

#ifdef Q_OS_MACOS
    /* Повторный вызов (автоповтор автоподключения) при живой попытке не должен
     * создавать новую сессию — иначе каталог сессии удаляется из-под
     * работающего openconnect. */
    if (!helperVpnSession.isEmpty()) return;
#endif

    if (ui->serverList->currentText().isEmpty()) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Укажите шлюз, например vpn.example.com:443"));
        return;
    }

    ss = new StoredServer();

    name = ui->serverList->currentText();
    rval = ss->load(name);
    if (rval < 0 || (rval == 0 && startup_connect)) {
        if (statusDetail) statusDetail->setText(T("Не удалось загрузить сохранённый профиль."));
        /* Ревью: сбой загрузки профиля должен быть виден в журнале с причиной
         * (например, секрет профиля зашифрован для другого компьютера). */
        Logger::instance().addMessage(T("Профиль «%1» не загружен: %2")
            .arg(name, ss->m_last_err.isEmpty() ? T("причина неизвестна") : ss->m_last_err));
        startup_connect = false;
        delete ss;
        return;
    }
    if (rval == 0) { // new entry
        // remove http?:// from string
        if (name.contains("/")) {
            turl = QUrl::fromUserInput(name);
            name = NewProfileDialog::urlToName(turl);
        } else {
            turl = QUrl::fromUserInput("https://" + name);
        }

        if (turl.isValid() == false) {
            if (statusDetail) statusDetail->setText(T("Укажите действительный адрес VPN-шлюза."));
            delete ss;
            return;
        }

        if (rval == 0) { // if a new server ask and set the protocol
            NewProfileDialog dialog(this);

            dialog.setUrl(turl);
            dialog.setQuickConnect();
            if (dialog.exec() != QDialog::Accepted) {
                delete ss;
                return;
            }
            //dialog saves the host, so we load again
            name = dialog.getNewProfileName();
            if (ss->load(name) <= 0) {
                delete ss;
                return;
            }
        }

        if (name.compare(ui->serverList->currentText()) != 0) {
            // user typed https:// to a new entry. Replace the text of it
            // with the actual name.
            ui->serverList->setItemText(ui->serverList->currentIndex(), name);
        }
    } else {
        name = ss->get_server_gateway();
        if (name.contains("https://", Qt::CaseInsensitive)) {
            turl.setUrl(ss->get_server_gateway());
        } else {
            turl.setUrl("https://" + ss->get_server_gateway());
        }
    }

    query.setUrl(turl);

    /* ss is now deallocated by vpninfo */
    try {
        vpninfo = new VpnInfo(QStringLiteral("NeoRoute VPN"), ss, this);
    } catch (std::exception& ex) {
        delete ss;
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Ошибка инициализации VPN (%1).").arg(ex.what()));
        return;
    }

    this->minimize_on_connect = vpninfo->get_minimize();
    if (!vpninfo->setUrl(turl)) {
        if (statusDetail) statusDetail->setText(T("VPN-шлюз или протокол указан неверно."));
        startup_connect = false;
        delete vpninfo;
        return;
    }

    this->cmd_fd = vpninfo->get_cmd_fd();
    if (this->cmd_fd == INVALID_SOCKET) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Сбой связи с openconnect — перезапустите программу."));
        delete vpninfo; // профиль удаляется вместе с ним
        startup_connect = false;
        return;
    }

    if (ss->get_proxy()) {
        proxies = QNetworkProxyFactory::systemProxyForQuery(query);
        if (proxies.size() > 0 && proxies.at(0).type() != QNetworkProxy::NoProxy) {
            if (proxies.at(0).type() == QNetworkProxy::Socks5Proxy)
                url = "socks5://";
            else if (proxies.at(0).type() == QNetworkProxy::HttpCachingProxy
                || proxies.at(0).type() == QNetworkProxy::HttpProxy)
                url = "http://";

            if (url.isEmpty() == false) {
                QString str;
                if (proxies.at(0).user().isEmpty() != true) {
                    str = proxies.at(0).user() + ":" + proxies.at(0).password() + "@";
                }
                str += proxies.at(0).hostName();
                if (proxies.at(0).port() != 0) {
                    str += ":" + QString::number(proxies.at(0).port());
                }

                Logger::instance().addMessage(T("Используем системный прокси"));

                int ret = openconnect_set_http_proxy(vpninfo->vpninfo, str.toLatin1().data());
                if (ret != 0) {
                    Logger::instance().addMessage(T("Unexpected error setting proxy"));
                }
            }
        }
    }

    const SplitRules::Mode selectedMode = SplitRules::mode_from_int(ss->get_split_mode());
    const auto rules = SplitRules::parse(ss->get_split_nets(), ss->get_split_domains());
    const QString mode = selectedMode == SplitRules::Mode::Include ? QStringLiteral("only")
        : selectedMode == SplitRules::Mode::Exclude ? QStringLiteral("exclude") : QStringLiteral("all");
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    auto work = std::make_unique<QTemporaryDir>(QDir::temp().filePath(QStringLiteral("NeoRoute-session-XXXXXX")));
    const QString session = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QDir workDir(work->path());
    /* Windows — JScript-скрипт, macOS — bash-скрипт; контракт session.json
     * одинаковый, сценарий всегда кладётся внутрь сессионного каталога. */
#ifdef Q_OS_MACOS
    const QString scriptName = QStringLiteral("vpnc-script.sh");
#else
    const QString scriptName = QStringLiteral("vpnc-script.js");
#endif
    const QString scriptPath = workDir.filePath(scriptName);
    QJsonArray nets;
    for (const QString& net : rules.nets) nets.append(net);
    const auto config = QJsonDocument(QJsonObject{
        {QStringLiteral("version"), 1}, {QStringLiteral("sessionId"), session},
        {QStringLiteral("mode"), mode}, {QStringLiteral("nets"), nets},
        {QStringLiteral("preferDoh"), actionDoh && actionDoh->isChecked()}
    }).toJson(QJsonDocument::Compact);
    QSaveFile configFile(workDir.filePath(QStringLiteral("session.json")));
    const QString bundledScript = QDir(QCoreApplication::applicationDirPath()).filePath(scriptName);
    const bool scriptCopied = QFile::exists(bundledScript)
        ? QFile::copy(bundledScript, scriptPath)
        : QFile::copy(QDir(QCoreApplication::applicationDirPath()).filePath(
#ifdef Q_OS_MACOS
            QStringLiteral("../Resources/") + scriptName
#else
            scriptName
#endif
        ), scriptPath);
    const bool workOk = work->isValid();
    const bool rulesOk = selectedMode == SplitRules::Mode::All || rules.valid();
    const bool cfgOpen = configFile.open(QIODevice::WriteOnly);
    const bool cfgWrite = cfgOpen && configFile.write(config) == config.size();
    const bool cfgCommit = cfgWrite && configFile.commit();
    bool sessionPrepared = !workOk || !rulesOk || !scriptCopied || !cfgOpen || !cfgWrite || !cfgCommit;
    if (sessionPrepared) {
        Logger::instance().addMessage(T("sessionPrep: каталог=%1 правила=%2 (%3 сетей/%4 доменов, "
            "неверных: %5/%6) скрипт=%7 (%8) json: open=%9 write=%10 commit=%11 mode=%12")
            .arg(workOk ? QStringLiteral("ok") : QStringLiteral("fail"))
            .arg(rulesOk ? QStringLiteral("ok") : QStringLiteral("fail"))
            .arg(rules.nets.size()).arg(rules.domains.size())
            .arg(rules.invalidNets.size()).arg(rules.invalidDomains.size())
            .arg(scriptCopied ? QStringLiteral("ok") : QStringLiteral("fail"))
            .arg(QDir::toNativeSeparators(bundledScript))
            .arg(cfgOpen).arg(cfgWrite).arg(cfgCommit)
            .arg(mode));
        Logger::instance().addMessage(T("sessionPrep: неверные сети: %1 | неверные домены: %2")
            .arg(rules.invalidNets.join(QLatin1Char(' ')), rules.invalidDomains.join(QLatin1Char(' '))));
    }
#ifdef Q_OS_MACOS
    /* macOS: домены наблюдения передаются скрипту файлом domains.txt
     * (для /etc/resolver и поллера изученных IP), скрипт делается исполняемым. */
    if (!sessionPrepared) {
        QSaveFile domainsFile(workDir.filePath(QStringLiteral("domains.txt")));
        if (domainsFile.open(QIODevice::WriteOnly)) {
            const QByteArray domainsBytes = rules.domains.join(QLatin1Char('\n')).toUtf8();
            domainsFile.write(domainsBytes);
            if (domainsFile.commit()) {
                QFile::setPermissions(scriptPath,
                    QFile::ExeOwner | QFile::ReadOwner | QFile::WriteOwner |
                    QFile::ExeGroup | QFile::ReadGroup | QFile::ExeOther | QFile::ReadOther);
            } else {
                sessionPrepared = true;
            }
        } else {
            sessionPrepared = true;
        }
    }
    /* Привилегированный хелпер: настоящие ifconfig/route выполняются от root.
     * В сессию пишется мост-обёртка, пересылающая вызов через unix-сокет. */
    if (!sessionPrepared) {
        const QString realScript = QFile::exists(bundledScript)
            ? bundledScript
            : QDir(QCoreApplication::applicationDirPath()).filePath(
                QStringLiteral("../Resources/") + scriptName);
        const QString wrapper = writeHelperWrapper(scriptPath, workDir.path(), realScript, {});
        if (wrapper.isEmpty()) sessionPrepared = true;
    }
#endif
    if (sessionPrepared) {
        if (statusDetail) statusDetail->setText(T("Не удалось подготовить сессию маршрутизации. Проверьте правила, журнал и комплектность установки."));
        cmd_fd = INVALID_SOCKET;
        startup_connect = false;
        delete vpninfo;
        return;
    }
    routeSession = session;
    routeMode = mode;
    routeContextPath = workDir.filePath(QStringLiteral("context.json"));
    routeWork = work.release();
    vpninfo->routeSessionId = routeSession;
    vpninfo->routeMode = routeMode;
    vpninfo->routeContextPath = routeContextPath;
    vpninfo->routeScriptPath = QDir::toNativeSeparators(scriptPath);
    vpninfo->routeLogPath = workDir.filePath(QStringLiteral("vpnc.log"));
    routeDomains = rules.domains;
    routeWatchDns = selectedMode != SplitRules::Mode::All && ss->get_split_watch_dns() && !routeDomains.isEmpty();
#endif
    routeContextFailed = false;
    helperRestartRequested = false;
    activeProfile = ss->get_label();
    activeSplitMode = ss->get_split_mode();
    activeRoutingSummary = routingDescription(activeSplitMode);
    dnsRetryCount = 0;
    workerDone = false;
    changesPending = false;
    startupAttempt = startup_connect;
    Logger::instance().addMessage(T("Подключение: режим %1, DoH %2")
        .arg(mode, actionDoh && actionDoh->isChecked() ? T("запрошен") : T("не запрошен")));
    changeStatus(STATUS_CONNECTING);

    const QStringList urls = ListSources::enabled_download_urls(ss->get_split_list_urls());
    if (ss->get_split_lists_auto() && !urls.isEmpty() && !listsJob) {
        listsJob = new QProcess(this);
        connect(listsJob, &QProcess::finished, this, [this](int, QProcess::ExitStatus) {
            listsJob->deleteLater();
            listsJob = nullptr;
        });
        connect(listsJob, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                listsJob->deleteLater();
                listsJob = nullptr;
            }
        });
        listsJob->start(QCoreApplication::applicationFilePath(),
                        {QStringLiteral("--refresh-lists"), activeProfile});
    }

#ifdef Q_OS_MACOS
    /* macOS: openconnect CLI выполняется привилегированным хелпером от root
     * (utun требует root, а GUI-процесс его иметь не может). Секреты пишутся
     * в каталог сессии с правами 0600. */
    const QString certSessionPath = workDir.filePath(QStringLiteral("client-cert.pem"));
    const QString keySessionPath = workDir.filePath(QStringLiteral("client-key.pem"));
    QFile::remove(certSessionPath);
    QFile::remove(keySessionPath);
    const bool secretsCopied = QFile::copy(ss->get_cert_file(), certSessionPath)
        && QFile::copy(ss->get_key_file(), keySessionPath);
    if (secretsCopied) {
        QFile::setPermissions(certSessionPath, QFile::ReadOwner | QFile::WriteOwner);
        QFile::setPermissions(keySessionPath, QFile::ReadOwner | QFile::WriteOwner);
    }
    const QString gateway = ss->get_server_gateway();
    /* Локальный split-DNS: перехватывает домены профиля и выдаёт адрес CDN
     * только после того, как хелпер подтвердил маршрут через туннель.
     * Без этого свежий адрес видео-CDН уходил напрямую и блокировался. */
    QStringList splitDomains;
    for (const QString& dn : rules.domains) {
        const QString base = dn.trimmed();
        if (base.contains(QLatin1Char('.')) && !splitDomains.contains(base))
            splitDomains.append(base);
    }
    if (!splitDomains.isEmpty()) {
        stopSplitDns();
        splitDns = std::make_unique<neoroute::split_dns::Service>();
        neoroute::split_dns::ServiceOptions splitOptions;
        splitOptions.sessionDir = workDir.path().toStdString();
        for (const QString& base : splitDomains)
            splitOptions.domains.push_back(base.toStdString());
        std::string splitError;
        if (splitDns->start(splitOptions, &splitError)) {
            QFile portFile(workDir.filePath(QStringLiteral("split-dns.port")));
            if (portFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                portFile.write(QByteArray::number(static_cast<int>(splitDns->port())) + '\n');
                portFile.close();
                Logger::instance().addMessage(T("split-DNS: слушаю 127.0.0.1:%1 (%2 доменов)")
                    .arg(splitDns->port()).arg(splitDomains.size()));
            } else {
                stopSplitDns();
            }
        } else {
            splitDns.reset();
            Logger::instance().addMessage(T("split-DNS не запущен: %1")
                .arg(QString::fromStdString(splitError)));
        }
    }
    /* openconnect, запущенный хелпером от root, вызывает настоящий скрипт
     * из бандла (доверенный путь), а не мост из сессионного каталога. */
    const QString realScript = QDir::cleanPath(QDir(QCoreApplication::applicationDirPath())
        .filePath(QStringLiteral("../Resources/vpnc-script.sh")));
    const QString resp = secretsCopied ? helperVpnRequest(QStringList{
        QStringLiteral("START_VPN"), gateway, certSessionPath, keySessionPath,
        realScript, workDir.path(), QStringLiteral("GO")}) : QString();
    delete vpninfo; // владеет ss
    this->cmd_fd = INVALID_SOCKET;
    workerDone = true;
    if (!resp.startsWith(QStringLiteral("START_OK"))) {
        const QString detail = resp.section(QLatin1Char('\n'), 0, 0).trimmed();
        if (statusDetail) statusDetail->setText(T("Не удалось запустить VPN через хелпер."));
        Logger::instance().addMessage(T("Запуск openconnect через хелпер не удался: %1")
            .arg(detail.isEmpty() ? resp : detail));
        cmd_fd = INVALID_SOCKET;
        startup_connect = false;
        delete std::exchange(routeWork, nullptr);
        stopSplitDns();
        changeStatus(STATUS_DISCONNECTED);
        return;
    }
    helperVpnSession = workDir.path();
    helperVpnClock.start();
    Logger::instance().addMessage(T("openconnect запущен хелпером (%1)").arg(resp));
    if (!helperVpnTimer) {
        helperVpnTimer = new QTimer(this);
        connect(helperVpnTimer, &QTimer::timeout, this, &MainWindow::checkHelperVpn);
    }
    helperVpnTimer->start(2000);
    return;
#endif
    future = QtConcurrent::run(main_loop, vpninfo, this);
    futureWatcher.setFuture(future);
}

void MainWindow::requestQuit()
{
    /* Страховка: если штатное завершение застряло (ожидание помощника, DNS
     * или рабочего потока), выходим принудительно. Иначе установка обновления
     * не может заменить файлы — программа висит на «скачано 100%». */
    QTimer::singleShot(12000, qApp, []() { qApp->quit(); });
    quitting = true;
    startup_connect = false;
    pendingReconnect.clear();
    updateProfileUi();
    if (connectionState != STATUS_DISCONNECTED && connectionState != STATUS_DISCONNECTING)
        disconnectSession();
    else completeDisconnect();
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    if (!quitting && m_trayIcon && m_trayIcon->isVisible() && ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked()) {
        showMinimized();
        event->ignore();
        return;
    }
    if (!workerDone || dns_helper || systemDnsJob || connectionState != STATUS_DISCONNECTED) {
        event->ignore();
        requestQuit();
        return;
    }
    event->accept();
    requestQuit();
}

void MainWindow::request_update_stats()
{
    char cmd = OC_CMD_STATS;
    if (this->cmd_fd != INVALID_SOCKET) {
        int ret = pipe_write(this->cmd_fd, &cmd, 1);
        if (ret < 0) {
            Logger::instance().addMessage(T("update_stats: IPC error: %1").arg(net_errno));
            if (this->timer->isActive())
                this->timer->stop();
        }
    } else {
        Logger::instance().addMessage(T("update_stats: invalid socket"));
        if (this->timer->isActive())
            this->timer->stop();
    }
}

void MainWindow::readSettings()
{
    OcSettings settings;
    settings.beginGroup("MainWindow");
    resize(settings.value("size").toSize());
    if (settings.contains("pos")) {
        move(settings.value("pos").toPoint());
    }
    settings.endGroup();

    settings.beginGroup("Settings");
    ui->actionMinimizeToTheNotificationArea->setChecked(settings.value("minimizeToTheNotificationArea", true).toBool());
    ui->actionMinimizeTheApplicationInsteadOfClosing->setChecked(settings.value("minimizeTheApplicationInsteadOfClosing", true).toBool());
    ui->actionStartMinimized->setChecked(settings.value("startMinimized", false).toBool());

    /* Сохраняем немедленно: иначе при выключении компьютера без штатного
     * закрытия программы настройка терялась и галочка «исчезала». */
    const auto persist = [](const char* key, QAction* action) {
        QObject::connect(action, &QAction::toggled, action, [key](bool checked) {
            OcSettings s;
            s.setValue(QStringLiteral("Settings/") + QLatin1String(key), checked);
            s.sync();
        });
    };
    persist("startMinimized", ui->actionStartMinimized);
    persist("minimizeToTheNotificationArea", ui->actionMinimizeToTheNotificationArea);
    persist("minimizeTheApplicationInsteadOfClosing", ui->actionMinimizeTheApplicationInsteadOfClosing);

    ui->actionSingleInstanceMode->setChecked(settings.value("singleInstanceMode", true).toBool());
    connect(ui->actionSingleInstanceMode, &QAction::toggled, [](bool checked) {
        OcSettings settings;
        settings.setValue("Settings/singleInstanceMode", checked);
    });

    int loglevel = settings.value("logLevel", PRG_INFO).toInt();
    int action_idx = app_loglevel_tab(loglevel);

    if (action_idx == -1 )
        action_idx = app_loglevel_tab(PRG_INFO); //fallback to default

    ui->LogLevelGroup->actions().at(action_idx)->setChecked(true);

    settings.endGroup();
}

void MainWindow::writeSettings()
{
    OcSettings settings;
    settings.beginGroup("MainWindow");
    settings.setValue("size", size());
    settings.setValue("pos", pos());
    settings.endGroup();

    settings.beginGroup("Settings");
    settings.setValue("minimizeToTheNotificationArea", ui->actionMinimizeToTheNotificationArea->isChecked());
    settings.setValue("minimizeTheApplicationInsteadOfClosing", ui->actionMinimizeTheApplicationInsteadOfClosing->isChecked());
    settings.setValue("startMinimized", ui->actionStartMinimized->isChecked());
    settings.setValue("singleInstanceMode", ui->actionSingleInstanceMode->isChecked());
    settings.setValue("logLevel", this->get_log_level());
    settings.endGroup();

    if (ui->serverList->currentIndex() >= 0)
        settings.setValue("Profiles/currentLabel", ui->serverList->itemText(ui->serverList->currentIndex()));
}

void MainWindow::createLogDialog()
{
    auto dialog{ new LogDialog() };

    disconnect(ui->viewLogButton, &QPushButton::clicked,
        this, &MainWindow::createLogDialog);

    connect(ui->viewLogButton, &QPushButton::clicked,
        dialog, &QDialog::show);
    connect(ui->viewLogButton, &QPushButton::clicked,
        dialog, &QDialog::raise);
    connect(ui->viewLogButton, &QPushButton::clicked,
        dialog, &QDialog::activateWindow);

    connect(dialog, &QDialog::finished,
        [this]() {
            connect(ui->viewLogButton, &QPushButton::clicked,
                this, &MainWindow::createLogDialog);
        });
    connect(dialog, &QDialog::finished,
        dialog, &QDialog::deleteLater);

    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::createTrayIcon()
{
    m_trayIconMenu = new QMenu(this);

    m_trayIconMenuConnections = new QMenu(this);
    m_trayIconMenu->addMenu(m_trayIconMenuConnections);
    m_disconnectAction = new QAction(T("Отключить"), this);
    m_trayIconMenu->addAction(m_disconnectAction);
    connect(m_disconnectAction, &QAction::triggered,
        this, &MainWindow::on_disconnectClicked);

    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionLogWindow);
    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionMinimize);
    m_trayIconMenu->addAction(ui->actionRestore);
    m_trayIconMenu->addSeparator();
    m_trayIconMenu->addAction(ui->actionQuit);

    m_trayIcon = new QSystemTrayIcon(this);
    m_trayIcon->setContextMenu(m_trayIconMenu);
    m_trayIcon->setToolTip(QStringLiteral("Отключено"));
}

void MainWindow::iconActivated(QSystemTrayIcon::ActivationReason reason)
{
    switch (reason) {
    case QSystemTrayIcon::Trigger:
    case QSystemTrayIcon::DoubleClick:
    case QSystemTrayIcon::MiddleClick:
#ifdef Q_OS_WIN
        if (isMinimized()) {
            showNormal();
        } else {
            showMinimized();
        }
#endif
        break;
    default:
        break;
    }
}

void MainWindow::on_actionNewProfile_triggered()
{
    NewProfileDialog dialog(this);
    connect(&dialog, &NewProfileDialog::connect,
        this, &MainWindow::on_connectClicked,
        Qt::QueuedConnection);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    ui->serverList->setCurrentText(dialog.getNewProfileName());
}

void MainWindow::on_actionNewProfileAdvanced_triggered()
{
    // TODO: the new profile has no name yet...
    EditDialog dialog("", this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    reload_settings();
    ui->serverList->setCurrentText(dialog.getEditedProfileName());
}

void MainWindow::on_actionEditSelectedProfile_triggered()
{
    const QString name = ui->serverList->currentText();
    if (name.isEmpty()) return;
    // Track configured values, not mutable per-session diagnostics or credentials learned by OpenConnect.
    const auto snapshot = [](const QString& profile) {
        OcSettings settings;
        settings.beginGroup(QStringLiteral("server:") + profile);
        static const QStringList relevant = {
            QStringLiteral("server"), QStringLiteral("username"), QStringLiteral("protocol-name"),
            QStringLiteral("split-mode"), QStringLiteral("split-domains"), QStringLiteral("split-nets"),
            QStringLiteral("split-watch-dns"), QStringLiteral("disable-udp"), QStringLiteral("proxy"),
            QStringLiteral("ca-cert"), QStringLiteral("client-cert"), QStringLiteral("client-key"),
            QStringLiteral("interface-name"), QStringLiteral("vpnc-script"), QStringLiteral("batch"),
            QStringLiteral("reconnect-timeout"), QStringLiteral("dtls_attempt_period"), QStringLiteral("groupname")
        };
        QVariantMap values;
        for (const QString& key : relevant) values.insert(key, settings.value(key));
        return values;
    };
    const auto before = snapshot(name);
    EditDialog dialog(name, this);
    if (dialog.exec() != QDialog::Accepted) return;
    const QString updated = dialog.getEditedProfileName();
    reload_settings();
    ui->serverList->setCurrentText(updated);
    if (connectionState != STATUS_CONNECTED || activeProfile != name || before == snapshot(updated)) return;

    changesPending = true;
    if (statusDetail) statusDetail->setText(T("Изменения сохранены. Для применения переподключитесь."));
    QMessageBox box(QMessageBox::Question, T("Применить изменения"),
        T("Изменения сохранены. Переподключиться сейчас? Соединение ненадолго прервётся."),
        QMessageBox::NoButton, this);
    auto* apply = box.addButton(T("Переподключить"), QMessageBox::AcceptRole);
    box.addButton(T("Позже"), QMessageBox::RejectRole);
    box.setDefaultButton(apply);
    box.exec();
    if (box.clickedButton() == apply && connectionState == STATUS_CONNECTED && activeProfile == name) {
        pendingReconnect = updated;
        disconnectSession();
    }
}

/* Экспорт профиля в переносимый файл: имя профиля, все поля (сервер, режим,
 * сети, домены, списки) и расшифрованный закрытый ключ клиента. Файл
 * содержит секрет — предупреждаем перед сохранением. */
void MainWindow::on_actionExportProfile_triggered()
{
    if (quitting) return;
    const QString name = ui->serverList->currentText();
    if (name.isEmpty()) return;
    OcSettings settings;
    const QString group = QStringLiteral("server:") + name;
    if (!settings.childGroups().contains(group)) {
        QMessageBox::information(this, T("Экспорт профиля"),
            T("Сначала сохраните профиль (подключитесь или отредактируйте его)."));
        return;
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
        if (key == QStringLiteral("client-key")) {
            QString plain;
            if (!CryptData::decode(gateway, value.toString().toUtf8(), plain)
                && value.toString().contains(QStringLiteral("-----BEGIN")))
                plain = value.toString();
            if (plain.isEmpty()) {
                QMessageBox::warning(this, T("Экспорт профиля"),
                    T("Не удалось прочитать закрытый ключ профиля на этом компьютере."));
                return;
            }
            profile.insert(key, plain);
        } else if (value.type() == QVariant::ByteArray) {
            profile.insert(key, QString::fromUtf8(value.toByteArray()));
        } else {
            profile.insert(key, value.toString());
        }
    }
    QJsonObject root{
        { QStringLiteral("format"), QStringLiteral("neoroute-profile") },
        { QStringLiteral("version"), 1 },
        { QStringLiteral("exported"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate) },
        { QStringLiteral("name"), name },
        { QStringLiteral("profile"), profile }
    };
    const QString suggested = QDir(QStandardPaths::writableLocation(QStandardPaths::DesktopLocation))
        .filePath(name + QStringLiteral(".nrprofile"));
    const QString path = QFileDialog::getSaveFileName(this, T("Экспорт профиля"), suggested,
        T("Профиль NeoRoute (*.nrprofile);;Все файлы (*)"));
    if (path.isEmpty()) return;
    const auto answer = QMessageBox::question(this, T("Экспорт профиля"),
        T("Файл будет содержать закрытый ключ VPN — фактически это ключ доступа к серверу.\n\n"
           "Сохраняйте его так же, как хранили бы сам ключ. Продолжить?"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer != QMessageBox::Yes) return;
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)
        || file.write(QJsonDocument(root).toJson(QJsonDocument::Indented)) <= 0 || !file.commit()) {
        QMessageBox::warning(this, T("Экспорт профиля"),
            T("Не удалось записать файл:\n%1").arg(path));
        return;
    }
    QMessageBox::information(this, T("Экспорт профиля"),
        T("Профиль «%1» сохранён в файл:\n%2\n\nНа другом компьютере: меню «Профили» → "
           "«Импорт профиля из файла…».").arg(name, path));
}

/* Импорт профиля из файла экспорта: поля профиля и ключ в открытом виде —
 * при первом сохранении ключ шифруется штатным механизмом (Keychain/DPAPI). */
void MainWindow::on_actionImportProfile_triggered()
{
    if (quitting) return;
    const QString path = QFileDialog::getOpenFileName(this, T("Импорт профиля"),
        QStandardPaths::writableLocation(QStandardPaths::DesktopLocation),
        T("Профиль NeoRoute (*.nrprofile);;Все файлы (*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, T("Импорт профиля"), T("Не удалось открыть файл:\n%1").arg(path));
        return;
    }
    QJsonParseError parseError {};
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &parseError);
    const QJsonObject root = doc.object();
    if (parseError.error != QJsonParseError::NoError
        || root.value(QStringLiteral("format")).toString() != QStringLiteral("neoroute-profile")) {
        QMessageBox::warning(this, T("Импорт профиля"),
            T("Это не файл профиля NeoRoute."));
        return;
    }
    const QJsonObject profile = root.value(QStringLiteral("profile")).toObject();
    const QString server = profile.value(QStringLiteral("server")).toString();
    const QString cert = profile.value(QStringLiteral("client-cert")).toString();
    const QString key = profile.value(QStringLiteral("client-key")).toString();
    if (server.isEmpty() || cert.isEmpty() || key.isEmpty()) {
        QMessageBox::warning(this, T("Импорт профиля"),
            T("В файле нет сервера, сертификата или ключа."));
        return;
    }
    QString name = root.value(QStringLiteral("name")).toString();
    if (name.isEmpty()) name = server;
    OcSettings settings;
    const QString group = QStringLiteral("server:") + name;
    if (settings.childGroups().contains(group)) {
        const auto answer = QMessageBox::question(this, T("Импорт профиля"),
            T("Профиль «%1» уже существует. Заменить его данными из файла?").arg(name),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) return;
        settings.remove(group);
    }
    for (auto it = profile.constBegin(); it != profile.constEnd(); ++it)
        settings.setValue(group + QLatin1Char('/') + it.key(), it.value().toVariant());
    if (!settings.contains(group + QStringLiteral("/neoroute-id")))
        settings.setValue(group + QStringLiteral("/neoroute-id"),
            QUuid::createUuid().toString(QUuid::WithoutBraces));
    settings.setValue(QStringLiteral("Profiles/currentLabel"), name);
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        QMessageBox::warning(this, T("Импорт профиля"), T("Не удалось сохранить профиль."));
        return;
    }
    reload_settings();
    ui->serverList->setCurrentText(name);
    QMessageBox::information(this, T("Импорт профиля"),
        T("Профиль «%1» импортирован. Можно подключаться.").arg(name));
}

/* Копирует все значения группы профиля в новую группу. Типы значений
 * сохраняются; вызывающий отвечает за neoroute-id и синхронизацию. */
static bool copyProfileGroup(OcSettings& settings, const QString& from, const QString& to)
{
    if (!settings.childGroups().contains(from)) return false;
    settings.beginGroup(from);
    const QStringList keys = settings.childKeys();
    QVariantMap values;
    for (const QString& k : keys) values.insert(k, settings.value(k));
    settings.endGroup();
    if (values.isEmpty()) return false;
    for (auto it = values.constBegin(); it != values.constEnd(); ++it)
        settings.setValue(to + QLatin1Char('/') + it.key(), it.value());
    return true;
}

void MainWindow::on_actionRenameProfile_triggered()
{
    if (connectionState != STATUS_DISCONNECTED || quitting) return;
    const QString oldName = ui->serverList->currentText();
    if (oldName.isEmpty()) return;
    OcSettings settings;
    const QString oldGroup = QStringLiteral("server:") + oldName;
    if (!settings.childGroups().contains(oldGroup)) {
        QMessageBox::information(this, T("Переименовать профиль"),
            T("Сначала сохраните профиль (подключитесь или отредактируйте его)."));
        return;
    }
    bool accepted = false;
    const QString newName = QInputDialog::getText(this, T("Переименовать профиль"),
        T("Новое название профиля «%1». Стабильный идентификатор сохраняется — "
           "привязка «Использовать при входе в Windows» не теряется.").arg(oldName),
        QLineEdit::Normal, oldName, &accepted).trimmed();
    if (!accepted) return;
    if (newName.isEmpty() || newName == oldName) return;
    if (newName.contains(QLatin1Char('/')) || newName.contains(QLatin1Char('\\'))) {
        QMessageBox::warning(this, T("Переименовать профиль"),
            T("Название не может содержать символы «/» и «\\»."));
        return;
    }
    const QString newGroup = QStringLiteral("server:") + newName;
    if (settings.childGroups().contains(newGroup)) {
        QMessageBox::warning(this, T("Переименовать профиль"),
            T("Профиль с таким названием уже существует."));
        return;
    }
    if (!copyProfileGroup(settings, oldGroup, newGroup)) {
        QMessageBox::warning(this, T("Переименовать профиль"), T("Не удалось прочитать профиль."));
        return;
    }
    settings.remove(oldGroup);
    if (settings.value(QStringLiteral("Profiles/currentLabel")).toString() == oldName)
        settings.setValue(QStringLiteral("Profiles/currentLabel"), newName);
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        QMessageBox::warning(this, T("Переименовать профиль"), T("Не удалось записать профиль в реестр."));
        return;
    }
    Logger::instance().addMessage(T("Профиль «%1» переименован в «%2»").arg(oldName, newName));
    reload_settings();
    ui->serverList->setCurrentText(newName);
}

void MainWindow::on_actionDuplicateProfile_triggered()
{
    if (connectionState != STATUS_DISCONNECTED || quitting) return;
    const QString src = ui->serverList->currentText();
    if (src.isEmpty()) return;
    OcSettings settings;
    const QString srcGroup = QStringLiteral("server:") + src;
    if (!settings.childGroups().contains(srcGroup)) {
        QMessageBox::information(this, T("Дублировать профиль"),
            T("Сначала сохраните профиль (подключитесь или отредактируйте его)."));
        return;
    }
    QString dst = T("%1 (копия)").arg(src);
    const QString base = dst;
    for (int i = 2; settings.childGroups().contains(QStringLiteral("server:") + dst); ++i)
        dst = T("%1 (копия %2)").arg(base).arg(i);
    if (!copyProfileGroup(settings, srcGroup, QStringLiteral("server:") + dst)) {
        QMessageBox::warning(this, T("Дублировать профиль"), T("Не удалось прочитать профиль."));
        return;
    }
    /* Копия получает собственный стабильный ID: это независимый профиль,
     * а не второе имя того же подключения. */
    settings.setValue(QStringLiteral("server:") + dst + QStringLiteral("/neoroute-id"),
        QUuid::createUuid().toString(QUuid::WithoutBraces));
    settings.sync();
    if (settings.status() != QSettings::NoError) {
        QMessageBox::warning(this, T("Дублировать профиль"), T("Не удалось записать профиль в реестр."));
        return;
    }
    Logger::instance().addMessage(T("Создана копия профиля: «%1» → «%2»").arg(src, dst));
    reload_settings();
    ui->serverList->setCurrentText(dst);
}

void MainWindow::on_actionRemoveSelectedProfile_triggered()
{
    if (connectionState != STATUS_DISCONNECTED) return;
    const QString label = ui->serverList->currentText();
    if (label.isEmpty()) return;
    QMessageBox box(QMessageBox::Question, T("Удалить профиль"),
        T("Удалить профиль «%1»?").arg(label), QMessageBox::NoButton, this);
    auto* remove = box.addButton(T("Удалить"), QMessageBox::DestructiveRole);
    auto* cancel = box.addButton(T("Отмена"), QMessageBox::RejectRole);
    box.setDefaultButton(cancel);
    box.exec();
    if (box.clickedButton() == remove && connectionState == STATUS_DISCONNECTED) {
        OcSettings settings;
        settings.remove(QStringLiteral("server:") + label);
        settings.sync();
        reload_settings();
    }
}

/* «О программе» намеренно НЕ переводится из файлов: текст зашит в двух
 * вариантах — русском и английском. Файлы переводов не должны иметь
 * возможности менять сведения об авторах, лицензии и происхождении программы. */
void MainWindow::on_actionAbout_triggered()
{
    const bool ru = Translations::effectiveCode() == QLatin1String("ru");
    QString txt;
    if (ru) {
        txt = QStringLiteral("<h2>%1 %2</h2>").arg(QStringLiteral(APP_DISPLAY_NAME), QStringLiteral(PROJECT_VERSION));
        txt += QStringLiteral("<p>Клиент VPN с раздельной маршрутизацией на основе OpenConnect.</p>");
        txt += QStringLiteral("<p>Версия %1 (%2 бит)</p>").arg(QStringLiteral(PROJECT_VERSION))
                   .arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
        txt += QStringLiteral("<p>Программа создана на основе <b>OpenConnect</b> "
                              "(клиент openconnect-gui, GPL-2.0)<br>"
                              "и дополнена раздельной маршрутизацией по доменам и подсетям.</p>");
    } else {
        txt = QStringLiteral("<h2>%1 %2</h2>").arg(QStringLiteral(APP_DISPLAY_NAME), QStringLiteral(PROJECT_VERSION));
        txt += QStringLiteral("<p>VPN client with split tunnelling based on OpenConnect.</p>");
        txt += QStringLiteral("<p>Version %1 (%2 bit)</p>").arg(QStringLiteral(PROJECT_VERSION))
                   .arg(QSysInfo::buildCpuArchitecture() == QLatin1String("i386") ? 32 : 64);
        txt += QStringLiteral("<p>Built on <b>OpenConnect</b> (the openconnect-gui client, GPL-2.0)<br>"
                              "and extended with split routing by domains and networks.</p>");
    }
    QMessageBox::about(this, ru ? QStringLiteral("О программе") : QStringLiteral("About"), txt);
}

/* «Лицензия и сборка» — тоже зашитый текст в двух вариантах (ru/en):
 * сведения о происхождении и лицензии не должны зависеть от файлов переводов. */
/* Уровень журнала, выбранный в меню «Уровень журнала» (LogLevelGroup).
 * Функция была случайно удалена при правке окна лицензии — восстановлена. */
int MainWindow::get_log_level()
{
    const QList<QAction*> actions = ui->LogLevelGroup->actions();
    for (int i = 0; i < actions.size() && i < 4; ++i) {
        if (actions.at(i)->isChecked())
            return app_loglevel_rtab[i];
    }
    return PRG_INFO;
}

void MainWindow::on_actionLicense_triggered()
{
    const bool ru = Translations::effectiveCode() == QLatin1String("ru");
    QString txt = QStringLiteral("<h2>%1 %2</h2>").arg(QStringLiteral(APP_DISPLAY_NAME), QStringLiteral(PROJECT_VERSION));
    if (ru) {
        txt += QStringLiteral("<br>Клиент VPN с раздельной маршрутизацией по доменам и подсетям.<br>");
        txt += QStringLiteral("<br><b>Основа проекта</b>");
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.infradead.org/openconnect\">OpenConnect</a> %1 — библиотека протокола VPN")
                   .arg(QString::fromLatin1(openconnect_get_version()));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://github.com/openconnect/openconnect-gui\">openconnect-gui</a> "
                              "(GPL-2.0) — исходная графическая оболочка, переработана под NeoRoute VPN");
        txt += QStringLiteral("<br><br><b>Компоненты сборки</b>");
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.qt.io\">Qt</a> %1").arg(QString::fromLatin1(QT_VERSION_STR));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.openssl.org\">OpenSSL</a> %1")
                   .arg(QSslSocket::sslLibraryVersionString());
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://github.com/gabime/spdlog\">spdlog</a> %1.%2.%3")
                   .arg(QString::number(SPDLOG_VER_MAJOR), QString::number(SPDLOG_VER_MINOR), QString::number(SPDLOG_VER_PATCH));
#ifdef Q_OS_WIN
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.wintun.net\">wintun</a> — драйвер виртуального адаптера");
#else
        txt += QStringLiteral("<br>&nbsp;&nbsp;• utun — встроенный туннельный интерфейс macOS");
#endif
        txt += QStringLiteral("<br><br><b>Сборка</b>");
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Компилятор: %1").arg(QStringLiteral(__VERSION__));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Дата сборки: %1, %2").arg(QString::fromLatin1(__DATE__), QString::fromLatin1(__TIME__));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Разрядность: %1 бит").arg(QSysInfo::buildCpuArchitecture() == QStringLiteral("i386") ? 32 : 64);
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Версия NeoRoute VPN: %1").arg(QStringLiteral(PROJECT_VERSION));
        txt += QStringLiteral("<br><br><b>Лицензия</b>");
        txt += QStringLiteral("<br>Программа распространяется по лицензии <a href=\"https://www.gnu.org/licenses/old-licenses/gpl-2.0.html\">GNU General Public License 2.0</a>.<br>");
        txt += QStringLiteral("<i>Программа предоставляется БЕЗ КАКИХ-ЛИБО ГАРАНТИЙ. Это свободное ПО, его можно распространять и/или изменять на условиях GPL версии 2.</i><br>");
    } else {
        txt += QStringLiteral("<br>VPN client with split routing by domains and networks.<br>");
        txt += QStringLiteral("<br><b>Project foundation</b>");
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.infradead.org/openconnect\">OpenConnect</a> %1 — the VPN protocol library")
                   .arg(QString::fromLatin1(openconnect_get_version()));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://github.com/openconnect/openconnect-gui\">openconnect-gui</a> "
                              "(GPL-2.0) — the original graphical shell, reworked for NeoRoute VPN");
        txt += QStringLiteral("<br><br><b>Build components</b>");
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.qt.io\">Qt</a> %1").arg(QString::fromLatin1(QT_VERSION_STR));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.openssl.org\">OpenSSL</a> %1")
                   .arg(QSslSocket::sslLibraryVersionString());
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://github.com/gabime/spdlog\">spdlog</a> %1.%2.%3")
                   .arg(QString::number(SPDLOG_VER_MAJOR), QString::number(SPDLOG_VER_MINOR), QString::number(SPDLOG_VER_PATCH));
#ifdef Q_OS_WIN
        txt += QStringLiteral("<br>&nbsp;&nbsp;• <a href=\"https://www.wintun.net\">wintun</a> — virtual adapter driver");
#else
        txt += QStringLiteral("<br>&nbsp;&nbsp;• utun — built-in macOS tunnel interface");
#endif
        txt += QStringLiteral("<br><br><b>Build</b>");
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Compiler: %1").arg(QStringLiteral(__VERSION__));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Build date: %1, %2").arg(QString::fromLatin1(__DATE__), QString::fromLatin1(__TIME__));
        txt += QStringLiteral("<br>&nbsp;&nbsp;• Word size: %1 bit").arg(QSysInfo::buildCpuArchitecture() == QStringLiteral("i386") ? 32 : 64);
        txt += QStringLiteral("<br>&nbsp;&nbsp;• NeoRoute VPN version: %1").arg(QStringLiteral(PROJECT_VERSION));
        txt += QStringLiteral("<br><br><b>License</b>");
        txt += QStringLiteral("<br>The program is distributed under the <a href=\"https://www.gnu.org/licenses/old-licenses/gpl-2.0.html\">GNU General Public License 2.0</a>.<br>");
        txt += QStringLiteral("<i>This program is provided WITHOUT ANY WARRANTY. It is free software; you may redistribute and/or modify it under the terms of the GPL version 2.</i><br>");
    }
    QMessageBox box(this);
    box.setWindowTitle(ru ? QStringLiteral("Лицензия и сборка") : QStringLiteral("License and build"));
    box.setTextFormat(Qt::RichText);
    box.setText(txt);
    box.setStandardButtons(QMessageBox::Ok);
    box.button(QMessageBox::Ok)->setText(ru ? QStringLiteral("OK") : QStringLiteral("OK"));
    box.exec();
}

void MainWindow::start_dns_helper()
{
#ifdef Q_OS_WIN
    if (dns_helper || routeSession.isEmpty() || !routeWatchDns || connectionState != STATUS_CONNECTED) return;
    const QString script = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("dnscache-routes.ps1"));
    const QString powershell = QDir(qEnvironmentVariable("SystemRoot")).filePath(
        QStringLiteral("System32/WindowsPowerShell/v1.0/powershell.exe"));
    if (!QFileInfo::exists(script) || !QFileInfo::exists(powershell)) {
        if (statusDetail) statusDetail->setText(T("Доменные маршруты недоступны: не найден помощник маршрутизации."));
        return;
    }
    dnsWork = new QTemporaryDir(QDir::temp().filePath(QStringLiteral("NeoRoute-dns-XXXXXX")));
    if (!dnsWork->isValid()) {
        delete std::exchange(dnsWork, nullptr);
        if (statusDetail) statusDetail->setText(T("Не удалось подготовить доменные правила."));
        return;
    }
    const QDir work(dnsWork->path());
    QSaveFile ruleFile(work.filePath(QStringLiteral("rules.txt")));
    const QByteArray text = routeDomains.join(QLatin1Char('\n')).toUtf8();
    if (!ruleFile.open(QIODevice::WriteOnly) || ruleFile.write(text) != text.size() || !ruleFile.commit()) {
        delete std::exchange(dnsWork, nullptr);
        if (statusDetail) statusDetail->setText(T("Не удалось сохранить доменные правила для помощника."));
        return;
    }
    dnsStopPath = work.filePath(QStringLiteral("stop"));
    const QString contextPath = routeContextPath;
    dnsReady = false;
    if (statusDetail) statusDetail->setText(T("Туннель поднят. Настраиваем маршрутизацию по доменам…"));
    auto* helper = new QProcess(this);
    dns_helper = helper;
    auto finalize = [this, helper](int code) {
        if (dns_helper != helper) return;
        helper->disconnect(this);
        dns_helper = nullptr;
        helper->deleteLater();
        delete std::exchange(dnsWork, nullptr);
        dnsStopPath.clear();
        dnsReady = false;
        if (connectionState == STATUS_CONNECTED) {
            if (std::exchange(helperRestartRequested, false)) {
                if (code == 0) QTimer::singleShot(0, this, &MainWindow::start_dns_helper);
                else if (statusDetail) statusDetail->setText(T("Перезапуск отменён: очистка доменных маршрутов не подтверждена."));
                return;
            }
            Logger::instance().addMessage(T("Помощник доменных маршрутов завершился (код %1)").arg(code));
            /* Не сдаёмся с первого раза: при медленном старте системы или
             * чужом каталоге временных файлов помощник может не найти контекст
             * и выйти с кодом 2 — перезапускаем его один раз. */
            if (code != 0 && dnsRetryCount < 3 && !quitting && !routeContextFailed && QFileInfo::exists(routeContextPath)) {
                ++dnsRetryCount;
                if (statusDetail && !changesPending)
                    statusDetail->setText(T("Настраиваем маршрутизацию по доменам…"));
                const QString session = routeSession;
                QTimer::singleShot(2000 * dnsRetryCount, this, [this, session]() {
                    if (routeSession == session && connectionState == STATUS_CONNECTED && !quitting)
                        start_dns_helper();
                });
                return;
            }
            if (statusDetail && !changesPending)
                statusDetail->setText(T("Доменные маршруты недоступны: помощник завершился. Проверьте журнал."));
        } else if (code != 0) {
            Logger::instance().addMessage(T("Помощник не подтвердил полную очистку маршрутов (код %1)").arg(code));
            pendingReconnect.clear();
            if (statusDetail) statusDetail->setText(T("Очистка доменных маршрутов не подтверждена. См. журнал."));
        }
        if (connectionState != STATUS_CONNECTED) completeDisconnect();
    };
    connect(helper, &QProcess::readyReadStandardOutput, this, [this, helper]() {
        while (helper->canReadLine()) {
            const QByteArray line = helper->readLine().trimmed();
            if (line == QByteArrayLiteral("READY") && connectionState == STATUS_CONNECTED) {
                dnsReady = true;
                if (statusDetail && !changesPending) statusDetail->clear();
            } else if (!line.isEmpty()) {
                Logger::instance().addMessage(T("Помощник DNS: %1").arg(QString::fromUtf8(line.left(240))));
            }
        }
    });
    connect(helper, &QProcess::readyReadStandardError, this, [helper]() {
        const auto text = helper->readAllStandardError().trimmed();
        if (!text.isEmpty()) Logger::instance().addMessage(T("Ошибка помощника: %1").arg(QString::fromLocal8Bit(text.left(400))));
    });
    connect(helper, &QProcess::finished, this, [finalize](int code, QProcess::ExitStatus exitState) {
        finalize(exitState == QProcess::NormalExit ? code : -1);
    });
    connect(helper, &QProcess::errorOccurred, this, [finalize](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) finalize(-1);
    });
    helper->setWorkingDirectory(dnsWork->path());
    QStringList arguments{QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
        QStringLiteral("-ExecutionPolicy"), QStringLiteral("Bypass"), QStringLiteral("-File"), script,
        QStringLiteral("-ContextPath"), contextPath, QStringLiteral("-RulesPath"), ruleFile.fileName(),
        QStringLiteral("-StopPath"), dnsStopPath, QStringLiteral("-SessionId"), routeSession,
        QStringLiteral("-ParentProcessId"), QString::number(QCoreApplication::applicationPid())};
    /* ExpectedMode принимает только only/exclude: для режима «весь трафик»
     * помощник не запускается вовсе, и передавать ему "all" нельзя. */
    if (routeMode == QStringLiteral("only") || routeMode == QStringLiteral("exclude")) {
        arguments << QStringLiteral("-ExpectedMode") << routeMode;
    }
    helper->start(powershell, arguments);
#endif
}

void MainWindow::stop_dns_helper()
{
    if (!dns_helper || dnsStopPath.isEmpty()) return;
    QFile signal(dnsStopPath);
    if (!signal.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        if (!QFileInfo::exists(dnsStopPath))
            Logger::instance().addMessage(T("Не удалось передать помощнику команду остановки"));
    }
}

void MainWindow::set_startup_connect(bool enabled)
{
    if (!enabled || quitting || connectionState != STATUS_DISCONNECTED) return;
    startupProfile = profileForStartup();
    if (startupProfile.isEmpty()) {
        if (statusDetail) statusDetail->setText(T("Не выбран профиль для входа в Windows."));
        return;
    }
    // Pin the migrated last-selected profile once; subsequent attempts use its stable ID.
    OcSettings settings;
    if (!settings.contains(QStringLiteral("Profiles/startupId"))) {
        const QString key = profileKey(startupProfile, QStringLiteral("neoroute-id"));
        QString id = settings.value(key).toString();
        if (id.isEmpty()) {
            id = QUuid::createUuid().toString(QUuid::WithoutBraces);
            settings.setValue(key, id);
        }
        settings.setValue(QStringLiteral("Profiles/startupId"), id);
        settings.sync();
        updateProfileUi();
    }
    startup_connect = true;
    startup_attempts = 0;
    QTimer::singleShot(0, this, &MainWindow::try_startup_connect);
}

void MainWindow::try_startup_connect()
{
    if (!startup_connect || quitting || startup_attempts >= 6) return;
    if (!workerDone || dns_helper || systemDnsJob || connectionState != STATUS_DISCONNECTED) {
        QTimer::singleShot(1000, this, &MainWindow::try_startup_connect);
        return;
    }
    const int index = ui->serverList->findText(startupProfile, Qt::MatchFixedString | Qt::MatchCaseSensitive);
    if (index < 0 || profileForStartup() != startupProfile) {
        startup_connect = false;
        if (statusDetail) statusDetail->setText(T("Профиль для входа в Windows изменился или удалён."));
        return;
    }
    ui->serverList->setCurrentIndex(index);
    ++startup_attempts;
    Logger::instance().addMessage(T("Автоподключение: профиль %1").arg(startupProfile));
    beginConnect();
}

#ifdef Q_OS_MACOS
/* Путь LaunchAgent автозапуска (маковый аналог ветки Windows Run). */
static QString macAutostartPath()
{
    return QDir::homePath() + QStringLiteral("/Library/LaunchAgents/ru.neoroute.vpn.login.plist");
}
#endif

bool MainWindow::autostart_enabled() const
{
#ifdef Q_OS_WIN
    QSettings run(QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"), QSettings::NativeFormat);
    return !run.value(QStringLiteral("NeoRoute VPN")).toString().isEmpty();
#elif defined(Q_OS_MACOS)
    return QFileInfo::exists(macAutostartPath());
#else
    return false;
#endif
}

void MainWindow::on_autostart_toggled(bool enabled)
{
#ifdef Q_OS_WIN
    /* Программа требует прав администратора, поэтому запись в HKCU\Run
     * Windows блокирует: при входе ничего не запускалось, а ручной запуск
     * каждый раз спрашивал подтверждение. Задача планировщика с флагом
     * «наивысшие права» стартует при входе молча — именно её и создаём. */
    const QString taskName = QStringLiteral("NeoRoute VPN");
    const QString path = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    QString command = QLatin1Char('"') + path + QLatin1Char('"');
    if (actionConnectOnStart->isChecked()) command += QStringLiteral(" --connect");
    command += QStringLiteral(" --autostart");
    const QString schtasks = QDir(qEnvironmentVariable("SystemRoot"))
                                 .filePath(QStringLiteral("System32/schtasks.exe"));

    QSettings run(QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                  QSettings::NativeFormat);
    run.remove(QStringLiteral("NeoRoute VPN"));
    run.sync();

    QProcess job;
    job.setProcessChannelMode(QProcess::MergedChannels);
    QStringList args;
    if (enabled) {
        args << QStringLiteral("/Create") << QStringLiteral("/TN") << taskName
             << QStringLiteral("/TR") << command
             << QStringLiteral("/SC") << QStringLiteral("ONLOGON")
             << QStringLiteral("/RL") << QStringLiteral("HIGHEST")
             << QStringLiteral("/IT") << QStringLiteral("/F");
    } else {
        args << QStringLiteral("/Delete") << QStringLiteral("/TN") << taskName << QStringLiteral("/F");
    }
    job.start(schtasks, args);
    if (!job.waitForStarted(4000) || !job.waitForFinished(15000)) {
        QMessageBox::warning(this, T("Автозапуск"), T("Не удалось изменить задачу автозапуска Windows."));
        return;
    }
    const QString output = QString::fromLocal8Bit(job.readAll()).trimmed();
    const bool ok = job.exitCode() == 0;
    Logger::instance().addMessage(T("Автозапуск (задача планировщика): %1 %2")
                                      .arg(enabled ? T("включён") : T("выключен"), output));
    if (!ok)
        QMessageBox::warning(this, T("Автозапуск"),
                             T("Не удалось изменить задачу автозапуска Windows.\nЗапустите программу от администратора."));
#elif defined(Q_OS_MACOS)
    /* macOS: LaunchAgent в ~/Library/LaunchAgents. RunAtLoad поднимает
     * приложение при входе в систему; --connect добавляется, если включено
     * автоподключение — ровно как в ветке Windows. */
    const QString path = macAutostartPath();
    if (!enabled) {
        QFile::remove(path);
        return;
    }
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::warning(this, T("Автозапуск"), T("Не удалось создать %1").arg(path));
        return;
    }
    QStringList arguments;
    arguments << QCoreApplication::applicationFilePath();
    if (actionConnectOnStart && actionConnectOnStart->isChecked())
        arguments << QStringLiteral("--connect");
    arguments << QStringLiteral("--autostart");
    QStringList xmlArgs;
    for (const QString& argument : arguments)
        xmlArgs << QStringLiteral("        <string>%1</string>")
                       .arg(QString(argument).replace(QLatin1Char('&'), QStringLiteral("&amp;"))
                                .replace(QLatin1Char('<'), QStringLiteral("&lt;")));
    const QString plist =
        QStringLiteral("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                       "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                       "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                       "<plist version=\"1.0\">\n<dict>\n"
                       "    <key>Label</key><string>ru.neoroute.vpn.login</string>\n"
                       "    <key>ProgramArguments</key>\n    <array>\n%1\n    </array>\n"
                       "    <key>RunAtLoad</key><true/>\n"
                       "    <key>LimitLoadToSessionType</key><string>Aqua</string>\n"
                       "</dict>\n</plist>\n").arg(xmlArgs.join(QLatin1Char('\n')));
    file.write(plist.toUtf8());
    file.close();
    Logger::instance().addMessage(T("Автозапуск: %1").arg(enabled ? T("включён") : T("выключен")));
#else
    Q_UNUSED(enabled);
#endif
}

QString MainWindow::nrptJournalPath() const
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return dir.isEmpty() ? QString() : QDir(dir).filePath(QStringLiteral("system-dns-nrpt.json"));
}

QString MainWindow::dnsJournalPath() const
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return dir.isEmpty() ? QString() : QDir(dir).filePath(QStringLiteral("system-dns-v1.json"));
}

void MainWindow::cancel_route_setup()
{
    if (!routeWork) return;
    QFile signal(QDir(routeWork->path()).filePath(QStringLiteral("cancel")));
    signal.open(QIODevice::WriteOnly | QIODevice::NewOnly);
}

void MainWindow::refresh_route_health()
{
#ifdef Q_OS_WIN
    if (connectionState != STATUS_CONNECTED || routeContextPath.isEmpty()) return;
    if (QFileInfo::exists(routeContextPath)) return;
    routeContextFailed = true;
    pendingReconnect.clear();
    const QString message = T("Маршрутизация текущей сессии больше не подтверждается. VPN отключается; затем подключитесь заново.");
    Logger::instance().addMessage(message);
    disconnectSession();
    if (statusDetail) statusDetail->setText(message);
#endif
}

/* macOS: одноразовый запрос к привилегированному хелперу через unix-сокет.
 * Ответ — всё, что хелпер написал до закрытия соединения. */
QString MainWindow::helperVpnRequest(const QStringList& lines)
{
    QLocalSocket sock;
    sock.connectToServer(QStringLiteral("/var/run/neoroute-helper.sock"));
    if (!sock.waitForConnected(2000)) {
        return QStringLiteral("ERROR helper недоступен");
    }
    for (const QString& line : lines) {
        sock.write(line.toUtf8() + QByteArrayLiteral("\n"));
    }
    sock.waitForBytesWritten(2000);
    QByteArray data;
    const qint64 cap = 256 * 1024;
    while (data.size() < cap) {
        if (!sock.waitForReadyRead(10000)) break; // хелпер закрывает соединение
        data += sock.readAll();
    }
    sock.disconnectFromServer();
    return QString::fromUtf8(data).trimmed();
}

/* macOS: монитор helper-VPN. Пока CONNECTING — ждёт контекста маршрутов
 * (признак готовности) или гибели процесса openconnect. Пока CONNECTED —
 * следит за жизнью процесса; падение = разрыв соединения. */
void MainWindow::checkHelperVpn()
{
    if (helperVpnSession.isEmpty()) return;
    const QString status = helperVpnRequest(QStringList{
        QStringLiteral("VPN_STATUS"), helperVpnSession, QStringLiteral("GO")});
    const bool running = status.contains(QStringLiteral("running"));
    const QString logPath = helperVpnSession + QStringLiteral("/openconnect.log");
    QString log;
    {
        QFile lf(logPath);
        if (lf.open(QIODevice::ReadOnly)) log = QString::fromUtf8(lf.readAll());
    }

    if (connectionState == STATUS_CONNECTING) {
        QFile context(routeContextPath);
        QJsonObject ctx;
        if (context.open(QIODevice::ReadOnly)) ctx = QJsonDocument::fromJson(context.readAll()).object();
        const bool routesReady = ctx.value(QStringLiteral("sessionId")).toString() == routeSession
            && !ctx.isEmpty();
        static const QRegularExpression ipRe(
            QStringLiteral("(?:Настроено как|Configured as)\\s+([0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)"));
        const auto m = ipRe.match(log);
        if (m.hasMatch() && ip.isEmpty()) {
            ip = m.captured(1);
            ui->ipV4Label->setText(ip);
            dns = QStringLiteral("по правилам профиля");
            ui->dnsLabel->setText(dns);
        }
        if (routesReady) {
            if (ip.isEmpty()) {
                ip = QStringLiteral("подключено");
                ui->ipV4Label->setText(ip);
                dns = QStringLiteral("по правилам профиля");
                ui->dnsLabel->setText(dns);
            }
            helperVpnClock.invalidate();
            changeStatus(STATUS_CONNECTED);
            return;
        }
        /* openconnect согласовывает TLS+DTLS 5-15 с, плюс маршруты больших
         * профилей (572 сети через route add по одной) — до 40 с. Ждём 90 с. */
        if (!running || helperVpnClock.elapsed() > 90000) {
            helperVpnTimer->stop();
            const QString err = log.section(QLatin1Char('\n'), -2, -2).trimmed();
            Logger::instance().addMessage(T("Соединение не установлено: %1 [отладка: ip='%2', ctxId='%3', наш='%4']")
                .arg(err.isEmpty() ? T("процесс openconnect завершился") : err.right(120),
                     ip, ctx.value(QStringLiteral("sessionId")).toString(), routeSession));
            if (statusDetail) statusDetail->setText(T("Соединение не установлено; подробности в журнале."));
            helperVpnSession.clear();
            startup_connect = false;
            stopSplitDns();
            changeStatus(STATUS_DISCONNECTED);
        }
        return;
    }

    if (connectionState == STATUS_CONNECTED && !running) {
        helperVpnTimer->stop();
        Logger::instance().addMessage(T("Соединение разорвано (openconnect завершился)."));
        disconnectSession();
    }
}

#ifdef Q_OS_WIN
/* Быстрая проверка: локальный резолвер отвечает на имя (rcode=0). */
/* Признак того, что локальный резолвер вообще отвечает: NXDOMAIN — тоже ответ.
 * Раньше требовался непустой ответ с кодом 0, из-за чего любой домен без
 * A-записи (или несуществующий) валил самопроверку, и системный DNS не
 * переключался никогда. */
static int probeLocalDnsRcode(const QString& name, int timeoutMs = 1200)
{
    QByteArray query = QByteArray::fromHex("000001000001000000000000");
    for (const QString& label : name.split(QLatin1Char('.'), Qt::SkipEmptyParts)) {
        query.append(static_cast<char>(label.size()));
        query.append(label.toLatin1());
    }
    query.append('\0');
    query.append(QByteArray::fromHex("00010001"));
    QUdpSocket socket;
    socket.connectToHost(QHostAddress::LocalHost, 53);
    if (!socket.waitForConnected(400)) return -1;
    if (socket.write(query) != query.size()) return -1;
    socket.flush();
    if (!socket.waitForReadyRead(timeoutMs)) return -1;
    QByteArray reply;
    reply.resize(static_cast<int>(socket.pendingDatagramSize()));
    socket.readDatagram(reply.data(), reply.size());
    if (reply.size() <= 12) return -1;
    return reply.at(3) & 0x0F;
}

/* Устройство ответа нас здесь не интересует: важно, что резолвер ответил
 * (0 — успех, 3 — имени нет). Молчание или мусор — сбой. */
static bool probeLocalDns(const QString& name, int timeoutMs = 1200)
{
    const int rcode = probeLocalDnsRcode(name, timeoutMs);
    return rcode == 0 || rcode == 3;
}
#endif

/* Windows: локальный split-DNS (порт того же механизма, что на macOS).
 * Стартует после подключения, когда известен ifIndex туннеля. */
#ifdef Q_OS_WIN
/* Ждём появления context.json (скрипт пишет его сразу после применения
 * маршрутов) и стартуем локальный DNS. Опрос каждые 50 мс, максимум 4 с. */
void MainWindow::startSplitDnsWhenReady(int attempt)
{
    if (connectionState != STATUS_CONNECTED || splitDnsWin || quitting) return;
    QFile context(routeContextPath);
    if (context.open(QIODevice::ReadOnly)) {
        const QJsonObject data = QJsonDocument::fromJson(context.readAll()).object();
        if (data.value(QStringLiteral("sessionId")).toString() == routeSession
            && data.value(QStringLiteral("tunnelIfIndex")).toVariant().toUInt() != 0) {
            startSplitDnsWindows();
            return;
        }
    }
    if (attempt >= 80) {
        Logger::instance().addMessage(T("split-DNS (Windows): context.json так и не появился"));
        return;
    }
    QTimer::singleShot(50, this, [this, attempt]() { startSplitDnsWhenReady(attempt + 1); });
}

void MainWindow::startSplitDnsWindows()
{
    Logger::instance().addMessage(T("split-DNS (Windows): вызов, доменов %1, context='%2'")
        .arg(routeDomains.size()).arg(routeContextPath));
    if (splitDnsWin || routeDomains.isEmpty()) return;
    QFile context(routeContextPath);
    if (!context.open(QIODevice::ReadOnly)) {
        Logger::instance().addMessage(T("split-DNS (Windows): нет context.json"));
        return;
    }
    const QJsonObject data = QJsonDocument::fromJson(context.readAll()).object();
    if (data.value(QStringLiteral("sessionId")).toString() != routeSession) {
        Logger::instance().addMessage(T("split-DNS (Windows): context от другой сессии"));
        return;
    }
    const unsigned tunnelIndex = data.value(QStringLiteral("tunnelIfIndex")).toVariant().toUInt();
    if (tunnelIndex == 0) {
        Logger::instance().addMessage(T("split-DNS (Windows): tunnelIfIndex=0"));
        return;
    }

    neoroute::split_dns_win::Options options;
    /* DoH-резолвер: запросы идут HTTPS-ом на 443, поэтому фильтрация DNS
     * провайдером на них не влияет. Работает в потоке резолвера. */
    options.doh = [](const neoroute::split_dns::Bytes& query)
        -> std::optional<neoroute::split_dns::Bytes> {
        static thread_local QNetworkAccessManager* nam = nullptr;
        if (!nam) nam = new QNetworkAccessManager();
        const QList<QUrl> endpoints{
            QUrl(QStringLiteral("https://1.1.1.1/dns-query")),
            QUrl(QStringLiteral("https://8.8.8.8/dns-query")),
        };
        for (const QUrl& endpoint : endpoints) {
            QNetworkRequest request(endpoint);
            request.setHeader(QNetworkRequest::ContentTypeHeader,
                              QStringLiteral("application/dns-message"));
            request.setRawHeader("Accept", "application/dns-message");
            request.setTransferTimeout(3000);
            QNetworkReply* reply = nam->post(request,
                QByteArray(reinterpret_cast<const char*>(query.data()),
                           static_cast<int>(query.size())));
            QEventLoop loop;
            QTimer guard;
            guard.setSingleShot(true);
            QObject::connect(&guard, &QTimer::timeout, &loop, &QEventLoop::quit);
            QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
            guard.start(3000);
            loop.exec();
            const QByteArray body = reply->readAll();
            const bool ok = reply->error() == QNetworkReply::NoError && body.size() > 12;
            reply->deleteLater();
            if (ok) {
                return neoroute::split_dns::Bytes(
                    reinterpret_cast<const std::uint8_t*>(body.constData()),
                    reinterpret_cast<const std::uint8_t*>(body.constData()) + body.size());
            }
        }
        return std::nullopt;
    };
    options.tunnelIfIndex = tunnelIndex;
    options.directIfIndex = data.value(QStringLiteral("directIfIndex")).toVariant().toUInt();
    for (const QString& domain : routeDomains) {
        const QString base = domain.trimmed();
        if (base.contains(QLatin1Char('.')))
            options.domains.push_back(base.toStdString());
    }
    // DNS провайдера для «чужих» имён подставляется при включении режима
    // системного DNS (этап 2); на этапе 1 сервис отвечает только за домены
    // профиля, остальные запросы к нему не приходят.
    splitDnsWin = std::make_unique<neoroute::split_dns_win::Service>();
    std::string error;
    if (!splitDnsWin->start(options, &error)) {
        splitDnsWin.reset();
        Logger::instance().addMessage(T("split-DNS (Windows): не запущен — %1")
            .arg(QString::fromStdString(error)));
        return;
    }
    Logger::instance().addMessage(T("split-DNS (Windows): слушаю 127.0.0.1:53, доменов %1, туннель if=%2, "
        "DNS провайдера: %3").arg(options.domains.size()).arg(tunnelIndex)
        .arg(QString::fromStdString(options.directUpstreams.empty() ? std::string("-")
             : options.directUpstreams.front())));

    /* Прежде чем переключать системный DNS на себя, убеждаемся, что резолвер
     * отвечает и на домен профиля, и на обычный сайт. Иначе легко оставить
     * машину без DNS — так уже случилось один раз. */
    QStringList probeCandidates;
    for (const QString& domain : routeDomains) {
        const QString base = domain.trimmed();
        if (base.contains(QLatin1Char('.')) && !base.startsWith(QLatin1Char('*')))
            probeCandidates << base;
        if (probeCandidates.size() >= 3) break;
    }
    bool okProfile = false;
    for (const QString& candidate : probeCandidates) {
        if (probeLocalDns(candidate)) { okProfile = true; break; }
    }
    const bool okDirect = probeLocalDns(QStringLiteral("ya.ru"));
    if (!okProfile || !okDirect) {
        Logger::instance().addMessage(T("split-DNS (Windows): самопроверка не прошла "
            "(домен профиля %1, обычный сайт %2) — системный DNS не переключаю.")
            .arg(okProfile ? QStringLiteral("ok") : QStringLiteral("СБОЙ"))
            .arg(okDirect ? QStringLiteral("ok") : QStringLiteral("СБОЙ")));
        return;
    }
    Logger::instance().addMessage(T("split-DNS (Windows): самопроверка пройдена"));
    if (actionDoh && actionDoh->isChecked()) apply_doh_dns(true);
}
#endif

/* macOS: локальный split-DNS держит слушатель на 127.0.0.1; останавливаем
 * его раньше openconnect, чтобы он не отвечал после отключения. */
void MainWindow::stopSplitDns()
{
#ifdef Q_OS_MACOS
    if (!splitDns) return;
    splitDns->stop();
    splitDns.reset();
    if (!helperVpnSession.isEmpty())
        QFile::remove(helperVpnSession + QStringLiteral("/split-dns.port"));
#endif
#ifdef Q_OS_WIN
    if (!splitDnsWin) return;
    splitDnsWin->stop();
    splitDnsWin.reset();
#endif
}

/* macOS: генерирует мост-обёртку к привилегированному хелперу
 * (/var/run/neoroute-helper.sock, root-демон launchd). Обёртка пересылает
 * вызов, окружение openconnect и получает вывод/код возврата обратно. */
QString MainWindow::writeHelperWrapper(const QString& path, const QString& sessionDir,
    const QString& scriptPath, const QStringList& args)
{
    const auto quoteForShell = [](const QString& v) {
        QString r = v;
        r.replace(QLatin1Char('\''), QLatin1String("'\\''"));
        return QLatin1Char('\'') + r + QLatin1Char('\'');
    };
    QString script = QStringLiteral(
        "#!/bin/bash\n"
        "# NeoRoute VPN - мост к привилегированному хелперу (root выполняет скрипт)\n"
        "SOCKET=/var/run/neoroute-helper.sock\n"
        "S='%1'\n"
        "B='%2'\n"
        "exec 3<>\"$SOCKET\" || { echo \"error: helper socket недоступен\"; exit 97; }\n"
        "printf 'HELLO 1\\n' >&3\n"
        "printf 'SESSION %s\\n' \"$S\" >&3\n"
        "printf 'SCRIPT %s\\n' \"$B\" >&3\n")
        .arg(quoteForShell(sessionDir), quoteForShell(scriptPath));
    for (const QString& a : args) {
        script += QStringLiteral("printf 'ARGS %s\\n' %1 >&3\n")
            .arg(quoteForShell(a));
    }
    script += QStringLiteral(
        "env | sed 's/^/ENV /' >&3\n"
        "printf 'ENVS_END\\n' >&3\n"
        "printf 'GO\\n' >&3\n"
        "OUT=$(cat <&3)\n"
        "CODE=$(printf '%s\\n' \"$OUT\" | sed -n 's/^EXIT //p' | tail -1)\n"
        "printf '%s\\n' \"$OUT\" | sed '/^EXIT /d'\n"
        "exit \"${CODE:-1}\"\n");
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return QString();
    f.write(script.toUtf8());
    f.close();
    QFile::setPermissions(path,
        QFile::ExeOwner | QFile::ReadOwner | QFile::WriteOwner |
        QFile::ExeGroup | QFile::ReadGroup | QFile::ExeOther | QFile::ReadOther);
    return path;
}


/* Синхронное восстановление DNS. Вызывается при завершении сеанса Windows
 * и при старте, если предыдущая сессия не успела вернуть настройки: иначе
 * машина загружается с DNS 127.0.0.1 без работающего резолвера и остаётся
 * без интернета. */

/* Фоновая уборка при старте: PowerShell с сотнями правил NRPT работает секунды,
 * и в потоке интерфейса это выглядело как зависание сразу после запуска. */

/* Задача «по требованию» с наивысшими правами: ярлык запускает её, и Windows
 * не показывает запрос UAC (сам .exe требует прав администратора). */
void MainWindow::ensureLaunchTask()
{
#ifdef Q_OS_WIN
    const QString exe = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    QProcess create;
    create.setProcessChannelMode(QProcess::MergedChannels);
    create.start(QDir(qEnvironmentVariable("SystemRoot")).filePath(QStringLiteral("System32/schtasks.exe")),
                 { QStringLiteral("/Create"), QStringLiteral("/TN"), QStringLiteral("NeoRoute VPN Launch"),
                   QStringLiteral("/TR"), QLatin1Char('"') + exe + QLatin1Char('"'),
                   QStringLiteral("/SC"), QStringLiteral("ONCE"),
                   QStringLiteral("/ST"), QStringLiteral("23:59"),
                   QStringLiteral("/RL"), QStringLiteral("HIGHEST"),
                   QStringLiteral("/IT"), QStringLiteral("/F") });
    if (!create.waitForStarted(4000) || !create.waitForFinished(15000)) return;
    if (create.exitCode() != 0)
        Logger::instance().addMessage(T("Задача запуска не создана: %1")
                                          .arg(QString::fromLocal8Bit(create.readAll()).trimmed()));
#endif
}

void MainWindow::startupNetworkRepair()
{
#ifdef Q_OS_WIN
    const QString script = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("system-dns.ps1"));
    const QString journal = dnsJournalPath();
    const QString nrpt = nrptJournalPath();
    const QString powershell = QDir(qEnvironmentVariable("SystemRoot")).filePath(
        QStringLiteral("System32/WindowsPowerShell/v1.0/powershell.exe"));
    if (!QFileInfo::exists(script)) return;
    QThread* worker = QThread::create([script, journal, nrpt, powershell]() {
        const auto run = [&](const QStringList& args) {
            QProcess p;
            p.setProcessChannelMode(QProcess::MergedChannels);
            p.start(powershell, args);
            if (p.waitForStarted(5000)) p.waitForFinished(30000);
            return QString::fromLocal8Bit(p.readAll()).trimmed();
        };
        run({ QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
              QStringLiteral("-ExecutionPolicy"), QStringLiteral("Bypass"), QStringLiteral("-File"), script,
              QStringLiteral("-Action"), QStringLiteral("NrptRestore"),
              QStringLiteral("-JournalPath"), nrpt.isEmpty() ? journal : nrpt });
        if (!journal.isEmpty() && QFileInfo::exists(journal))
            run({ QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
                  QStringLiteral("-ExecutionPolicy"), QStringLiteral("Bypass"), QStringLiteral("-File"), script,
                  QStringLiteral("-Action"), QStringLiteral("Restore"), QStringLiteral("-JournalPath"), journal });
        run({ QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"), QStringLiteral("-ExecutionPolicy"),
              QStringLiteral("Bypass"), QStringLiteral("-Command"),
              QStringLiteral("Get-NetAdapter | Where-Object { $_.Name -like 'oc.topstudia*' -and $_.Status -ne 'Up' } | "
                             "ForEach-Object { try { Remove-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction Stop } catch { } }") });
        QMetaObject::invokeMethod(QCoreApplication::instance(), []() {
            Logger::instance().addMessage(T("Уборка при старте завершена"));
        }, Qt::QueuedConnection);
    });
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    worker->start();
#endif
}

/* «Восстановить сеть»: одна кнопка вместо ручного удаления адаптера. */
void MainWindow::networkRecovery()
{
#ifdef Q_OS_WIN
    const QString script = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("system-dns.ps1"));
    const QString nrpt = nrptJournalPath();
    const QString journal = dnsJournalPath();
    const QString powershell = QDir(qEnvironmentVariable("SystemRoot")).filePath(
        QStringLiteral("System32/WindowsPowerShell/v1.0/powershell.exe"));
    const auto run = [&](const QStringList& args) {
        QProcess p;
        p.setProcessChannelMode(QProcess::MergedChannels);
        p.start(powershell, args);
        if (p.waitForStarted(5000)) p.waitForFinished(30000);
        return QString::fromLocal8Bit(p.readAll()).trimmed();
    };
    run({ QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
          QStringLiteral("-ExecutionPolicy"), QStringLiteral("Bypass"), QStringLiteral("-File"), script,
          QStringLiteral("-Action"), QStringLiteral("NrptRestore"),
          QStringLiteral("-JournalPath"), nrpt.isEmpty() ? journal : nrpt });
    run({ QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"), QStringLiteral("-ExecutionPolicy"),
          QStringLiteral("Bypass"), QStringLiteral("-Command"),
          QStringLiteral("Get-NetAdapter | Where-Object { $_.Name -like 'oc.topstudia*' } | "
                         "ForEach-Object { try { Remove-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction Stop } catch { } }") });
    run({ QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"), QStringLiteral("-ExecutionPolicy"),
          QStringLiteral("Bypass"), QStringLiteral("-Command"),
          QStringLiteral("Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Name -notlike 'oc.*' } | "
                         "ForEach-Object { try { Set-DnsClientServerAddress -InterfaceAlias $_.Name "
                         "-ResetServerAddresses -ErrorAction Stop } catch { } }") });
    QProcess::startDetached(QStringLiteral("ipconfig"), { QStringLiteral("/flushdns") });
    Logger::instance().addMessage(T("Восстановление сети: правила NRPT сняты, адаптеры NeoRoute убраны, DNS автоматический"));
    QMessageBox::information(this, T("Восстановить сеть"),
        T("Готово: правила и адаптеры NeoRoute убраны, DNS возвращён автоматическим настройкам.\n"
          "Если соединение было активно, подключитесь заново."));
#endif
}


/* Вызывается при завершении сеанса Windows. Никаких PowerShell: их запуск
 * давал окна ошибок и задерживал выход. Остатки (правила NRPT, DNS) убирает
 * фоновая уборка при следующем запуске. */
void MainWindow::shutdownPrepare()
{
    dnsWanted = false;
    stopSplitDns();
}

bool MainWindow::emergencyDnsRestore()
{
#ifdef Q_OS_WIN
    const QString journal = dnsJournalPath();
    const QString script = QDir(QCoreApplication::applicationDirPath())
                               .filePath(QStringLiteral("system-dns.ps1"));
    if (!QFileInfo::exists(script)) return false;
    const QString powershell = QDir(qEnvironmentVariable("SystemRoot")).filePath(
        QStringLiteral("System32/WindowsPowerShell/v1.0/powershell.exe"));
    /* Сначала всегда снимаем правила NRPT от прошлой сессии: без работающего
     * резолвера домены профиля не открываются — это выглядит как «нет сети». */
    {
        const QString nrptPath = nrptJournalPath();
        QProcess clean;
        clean.setProcessChannelMode(QProcess::MergedChannels);
        clean.start(powershell,
            { QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"),
              QStringLiteral("-NonInteractive"), QStringLiteral("-ExecutionPolicy"),
              QStringLiteral("Bypass"), QStringLiteral("-File"), script,
              QStringLiteral("-Action"), QStringLiteral("NrptRestore"),
              QStringLiteral("-JournalPath"), nrptPath.isEmpty() ? journal : nrptPath });
        if (clean.waitForStarted(3000)) clean.waitForFinished(10000);
        Logger::instance().addMessage(T("Правила NRPT прошлой сессии сняты"));
    }
    if (journal.isEmpty() || !QFileInfo::exists(journal)) return true;
    /* Локальный резолвер держит 53-й порт — освобождаем, иначе скрипт не сможет
     * проверить, что настройки вернулись. */
    stopSplitDns();
    QProcess proc;
    proc.setProcessChannelMode(QProcess::MergedChannels);
    proc.start(powershell,
        { QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"),
          QStringLiteral("-NonInteractive"), QStringLiteral("-ExecutionPolicy"),
          QStringLiteral("Bypass"), QStringLiteral("-File"), script,
          QStringLiteral("-Action"), QStringLiteral("Restore"),
          QStringLiteral("-JournalPath"), journal });
    if (!proc.waitForStarted(3000)) {
        Logger::instance().addMessage(T("Аварийное восстановление DNS: не удалось запустить скрипт"));
        return false;
    }
    proc.waitForFinished(8000);
    const bool sorted = !QFileInfo::exists(journal);
    Logger::instance().addMessage(sorted
        ? T("Аварийное восстановление DNS: настройки возвращены системе")
        : T("Аварийное восстановление DNS: журнал сохранён для повторной попытки"));
    return sorted;
#else
    return true;
#endif
}


/* ---------- Передача VPN между сессиями Windows ---------- */
namespace {
const char* kVpnControlName = "NeoRouteVPN.session";
}

void MainWindow::startVpnControlChannel()
{
    if (m_vpnControl) return;
    m_vpnControl = new QLocalServer(this);
    QLocalServer::removeServer(QLatin1String(kVpnControlName));
    if (!m_vpnControl->listen(QLatin1String(kVpnControlName))) {
        Logger::instance().addMessage(T("Канал передачи VPN недоступен: %1")
                                          .arg(m_vpnControl->errorString()));
        delete m_vpnControl;
        m_vpnControl = nullptr;
        return;
    }
    connect(m_vpnControl, &QLocalServer::newConnection, this, [this]() {
        while (QLocalSocket* socket = m_vpnControl->nextPendingConnection()) {
            socket->waitForReadyRead(2000);
            const QByteArray request = socket->readAll().trimmed();
            if (request != QByteArrayLiteral("RELEASE")) {
                socket->disconnectFromServer();
                socket->deleteLater();
                continue;
            }
            Logger::instance().addMessage(T("Другая сессия запросила VPN — отключаюсь"));
            m_releaseSocket = socket;
            if (connectionState == STATUS_DISCONNECTED) {
                m_releaseSocket->write("IDLE\n");
                m_releaseSocket->flush();
                m_releaseSocket->disconnectFromServer();
                m_releaseSocket = nullptr;
            } else {
                /* Не закрываем программу: другая учётка увидит «отключено»
                 * и сможет подключиться снова, когда освободим VPN. */
                disconnectSession();
            }
        }
    });
}


/* Асинхронная договорённость с другой сессией Windows. Раньше здесь был
 * блокирующий обмен: при обращении к собственному каналу интерфейс ждал до
 * 12 секунд и окно показывало «нет реакции». */
void MainWindow::beginConnectAfterRelease()
{
    if (connectionState != STATUS_DISCONNECTED || quitting) return;
    auto* socket = new QLocalSocket(this);
    auto* timer = new QTimer(this);
    timer->setSingleShot(true);
    const auto proceed = [this, socket, timer]() {
        timer->stop();
        socket->abort();
        socket->deleteLater();
        timer->deleteLater();
        if (connectionState == STATUS_DISCONNECTED && !quitting) beginConnect();
    };
    connect(timer, &QTimer::timeout, this, [this, proceed]() {
        Logger::instance().addMessage(T("Другая сессия не ответила — забираю VPN принудительно"));
        takeoverVpnFromOtherSession();
        proceed();
    });
    connect(socket, &QLocalSocket::readyRead, this, [this, socket, proceed]() {
        const QByteArray answer = socket->readAll();
        if (answer.contains("RELEASED")) {
            Logger::instance().addMessage(T("VPN в другой сессии освобождён"));
            proceed();
        } else if (answer.contains("IDLE")) {
            Logger::instance().addMessage(T("VPN свободен"));
            proceed();
        }
    });
    connect(socket, &QLocalSocket::errorOccurred, this, [socket, timer](QLocalSocket::LocalSocketError) {
        timer->stop();
        socket->deleteLater();
        timer->deleteLater();
    });
    socket->connectToServer(QStringLiteral("NeoRouteVPN.session"));
    timer->start(2500);
}

bool MainWindow::releaseVpnToOtherSession(int timeoutMs)
{
    /* Если мы сами держим VPN — нечего освобождать. */
    if (connectionState != STATUS_DISCONNECTED) return true;
    QLocalSocket probe;
    probe.connectToServer(QLatin1String(kVpnControlName));
    if (!probe.waitForConnected(700)) return true; // никто не держит
    probe.write("RELEASE\n");
    probe.flush();
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < timeoutMs) {
        if (probe.waitForReadyRead(500)) {
            const QByteArray answer = probe.readAll();
            if (answer.contains("RELEASED")) {
                Logger::instance().addMessage(T("VPN в другой сессии освобождён"));
                probe.disconnectFromServer();
                return true;
            }
        }
        if (probe.state() == QLocalSocket::UnconnectedState) break;
    }
    probe.abort();
    Logger::instance().addMessage(T("Другая сессия не ответила — забираю VPN принудительно"));
    takeoverVpnFromOtherSession();
    return true;
}

void MainWindow::takeoverVpnFromOtherSession()
{
    /* Резервный путь: гасим процессы программы в других сессиях, затем
     * возвращаем системный DNS, если он остался указывать на наш резолвер. */
    QProcess list;
    list.start(QStringLiteral("tasklist"),
               { QStringLiteral("/FI"), QStringLiteral("IMAGENAME eq NeoRouteVPN.exe"),
                 QStringLiteral("/FO"), QStringLiteral("CSV"), QStringLiteral("/NH") });
    list.waitForFinished(4000);
    const QString output = QString::fromLocal8Bit(list.readAllStandardOutput());
    const int selfPid = static_cast<int>(QCoreApplication::applicationPid());
    for (const QString& line : output.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QStringList fields = line.split(QStringLiteral("\",\""));
        if (fields.size() < 2) continue;
        QString pidText = fields.at(1);
        const int pid = pidText.remove(QLatin1Char('"')).toInt();
        if (pid <= 0 || pid == selfPid) continue;
        QProcess::startDetached(QStringLiteral("taskkill"),
                                { QStringLiteral("/PID"), QString::number(pid),
                                  QStringLiteral("/F") });
        Logger::instance().addMessage(T("Завершён процесс другой сессии: %1").arg(pid));
    }
    QThread::msleep(1500);
    emergencyDnsRestore();
}

void MainWindow::apply_doh_dns(bool enable)
{
#if defined(Q_OS_WIN) || defined(Q_OS_MACOS)
    dnsWanted = enable && connectionState == STATUS_CONNECTED && !quitting;
    if (systemDnsJob) return;
    const QString journal = dnsJournalPath();
    dnsRestoreNeeded = !journal.isEmpty() && QFileInfo::exists(journal);
    if ((dnsWanted && dnsApplied) || (!dnsWanted && !dnsRestoreNeeded)) return;
    const auto report = [this](const QString& msg) {
        systemDnsStatus = msg;
        Logger::instance().addMessage(msg);
    };
    if (journal.isEmpty() || !QDir().mkpath(QFileInfo(journal).absolutePath())) {
        report(T("DoH: не удалось подготовить каталог восстановления DNS."));
        return;
    }
    if (dnsWanted && (dnsRestoreNeeded || dnsCleanupFailed)) {
        report(T("DoH не применён: сначала нужно завершить восстановление DNS предыдущей сессии."));
        return;
    }

    const bool applying = dnsWanted;
#ifdef Q_OS_MACOS
    /* macOS: system-dns.sh из Resources выполняется привилегированным
     * хелпером через мост (networksetup требует прав администратора).
     * Имя физического интерфейса (BSD name, "en0") берётся из context.json. */
    const QString dnsScript = QDir(QCoreApplication::applicationDirPath())
        .filePath(QStringLiteral("../Resources/system-dns.sh"));
    QStringList dnsArgs{
        QStringLiteral("-Action"), applying ? QStringLiteral("Apply") : QStringLiteral("Restore"),
        QStringLiteral("-JournalPath"), journal};
    if (applying) {
        QFile context(routeContextPath);
        QJsonObject data;
        if (context.open(QIODevice::ReadOnly)) data = QJsonDocument::fromJson(context.readAll()).object();
        const QString direct = data.value(QStringLiteral("directIfIndex")).toString();
        const QString tunnelIf = data.value(QStringLiteral("tunnelIfIndex")).toString();
        const auto gateway = data.value(QStringLiteral("directNextHop")).toString();
        if (direct.isEmpty() || !direct.startsWith(QStringLiteral("en"))
            || direct == tunnelIf
            || QHostAddress(gateway).protocol() != QAbstractSocket::IPv4Protocol
            || data.value(QStringLiteral("sessionId")).toString() != routeSession) {
            report(T("DoH не применён: физический адаптер VPN-сессии не подтверждён."));
            return;
        }
        dnsArgs << QStringLiteral("-Interface") << direct;
    }
    const QString wrapperDir = QFileInfo(routeContextPath).absolutePath();
    const QString dnsWrapper = writeHelperWrapper(
        wrapperDir + QStringLiteral("/system-dns-wrapper.sh"),
        wrapperDir, dnsScript, dnsArgs);
    if (dnsWrapper.isEmpty()) {
        report(T("DoH не применён: не удалось записать мост к хелперу."));
        return;
    }
    const QString dnsProgram = QStringLiteral("/bin/bash");
    const QStringList args{dnsWrapper};
#else
    /* Вместо смены системного DNS адаптера ставим правила NRPT: Windows
     * направляет в наш резолвер только домены профиля. Системный DNS остаётся
     * провайдерским, поэтому падение программы больше не оставляет машину
     * без интернета — перестают открываться только сайты из правил. */
    const QString nrptJournal = nrptJournalPath();
    QStringList domainList;
    for (const QString& domain : routeDomains) {
        QString base = domain.trimmed().toLower();
        if (base.startsWith(QStringLiteral("*."))) base.remove(0, 2);
        if (base.contains(QLatin1Char('.')) && !domainList.contains(base))
            domainList << base;
    }
    QStringList args{QStringLiteral("-NoLogo"), QStringLiteral("-NoProfile"),
        QStringLiteral("-NonInteractive"), QStringLiteral("-ExecutionPolicy"), QStringLiteral("Bypass"),
        QStringLiteral("-File"), QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("system-dns.ps1")),
        QStringLiteral("-Action"), applying ? QStringLiteral("NrptApply") : QStringLiteral("NrptRestore"),
        QStringLiteral("-JournalPath"), nrptJournal.isEmpty() ? journal : nrptJournal};
    if (applying)
        args << QStringLiteral("-DomainList") << domainList.join(QLatin1Char(','));
    if (applying) {
        QFile context(routeContextPath);
        QJsonObject data;
        if (context.open(QIODevice::ReadOnly)) data = QJsonDocument::fromJson(context.readAll()).object();
        const int direct = data.value(QStringLiteral("directIfIndex")).toInt();
        const int tunnel = data.value(QStringLiteral("tunnelIfIndex")).toInt();
        const auto gateway = data.value(QStringLiteral("directNextHop")).toString();
        if (direct <= 0 || direct == tunnel || QHostAddress(gateway).protocol() != QAbstractSocket::IPv4Protocol
            || data.value(QStringLiteral("sessionId")).toString() != routeSession) {
            report(T("DoH не применён: физический адаптер VPN-сессии не подтверждён."));
            return;
        }
        args << QStringLiteral("-InterfaceIndex") << QString::number(direct)
             << QStringLiteral("-ExpectedNextHop") << gateway;
        /* Если работает локальный split-DNS, системный DNS указывает на него:
         * он отвечает за домены профиля и ставит маршруты до выдачи адреса.
         * Cloudflare (прежний режим DoH) в РФ заблокирован — не используем. */
        /* Cloudflare (прежний DoH) в РФ заблокирован. Пока резолвер не поднят,
         * используем DNS через туннель: 8.8.8.8 достижим только через VPN,
         * поэтому провайдер не может подменить или скрыть ответ. */
        if (splitDnsWin) {
            args << QStringLiteral("-Servers") << QStringLiteral("127.0.0.1");
        } else {
            args << QStringLiteral("-Servers") << QStringLiteral("8.8.8.8")
                 << QStringLiteral("8.8.4.4");
        }
    }

    const QString powershell = QDir(qEnvironmentVariable("SystemRoot")).filePath(
        QStringLiteral("System32/WindowsPowerShell/v1.0/powershell.exe"));
    const QString dnsProgram = powershell;
#endif

#ifdef Q_OS_MACOS
    /* Скрипты из бандла должны быть исполняемыми (права целевой машины). */
    for (const QString& helperScript : {dnsScript,
         QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("../Resources/vpnc-script.sh"))}) {
        QFile f(helperScript);
        if (f.exists()) {
            f.setPermissions(f.permissions() | QFile::ExeOwner | QFile::ExeGroup | QFile::ExeOther);
        }
    }
#endif

    auto* job = new QProcess(this);
    systemDnsJob = job;
    job->setProcessChannelMode(QProcess::MergedChannels);
    const auto finish = [this, job, applying, journal, report](bool ok) {
        if (systemDnsJob != job) return;
        const QString detail = QString::fromLocal8Bit(job->readAll().left(800)).trimmed().simplified();
        systemDnsJob = nullptr;
        job->deleteLater();
        dnsRestoreNeeded = QFileInfo::exists(journal);
        if (applying) {
            dnsApplied = ok;
            if (ok) {
                dnsRestoreDeferred = false;
                /* Сбрасываем кэш DNS-клиента: иначе Windows держит прежние
                 * «имени нет» до 15 минут и сайты выглядят недоступными. */
                QProcess::startDetached(QStringLiteral("ipconfig"),
                                        { QStringLiteral("/flushdns") });
                report(T("DoH: настройки физического интерфейса применены и проверены."));
            } else {
                report(T("DoH не применён: %1").arg(detail.isEmpty() ? T("ошибка запуска или проверки") : detail));
            }
            // Do not retry a failing Apply in a loop; roll back any recorded changes.
            if (!ok) dnsWanted = false;
            if (!dnsWanted && dnsRestoreNeeded) apply_doh_dns(false);
        } else {
            dnsApplied = false;
            /* DNS мог изменить кто-то другой — тогда скрипт никого не трогает и
             * возвращает DEFERRED. Это не сбой: молчим и повторим позже, иначе
             * предупреждение показывалось при каждом подключении. */
            const bool deferred = detail.startsWith(QStringLiteral("DEFERRED"), Qt::CaseInsensitive);
            dnsCleanupFailed = (!ok || dnsRestoreNeeded) && !deferred;
            if (deferred) {
                dnsRestoreDeferred = true;
                Logger::instance().addMessage(T("Восстановление DNS отложено: %1").arg(detail));
            } else if (!dnsCleanupFailed) {
                report(T("Исходные настройки DNS восстановлены или не менялись."));
            } else if (!dnsRestoreWarningShown) {
                dnsRestoreWarningShown = true;
                report(T("Восстановление DNS не подтверждено: %1. Подробности в журнале; исходное состояние сохранено для повторной попытки.")
                    .arg(detail.isEmpty() ? T("ошибка запуска или проверки") : detail));
                if (statusDetail) statusDetail->setText(systemDnsStatus);
                pendingReconnect.clear();
            } else {
                Logger::instance().addMessage(T("Восстановление DNS не подтверждено: %1").arg(detail));
            }
            if (dnsWanted && !dnsCleanupFailed) apply_doh_dns(true);
        }
        if (connectionState == STATUS_DISCONNECTING || quitting) completeDisconnect();
    };
    connect(job, &QProcess::finished, this, [finish](int code, QProcess::ExitStatus exitStatus) {
        finish(code == 0 && exitStatus == QProcess::NormalExit);
    });
    connect(job, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) finish(false);
    });
    job->start(dnsProgram, args);
#else
    Q_UNUSED(enable);
#endif
}

void MainWindow::restart_routing()
{
    if (connectionState != STATUS_CONNECTED) {
        if (statusDetail) statusDetail->setText(T("Маршрутизация настраивается при подключении."));
        return;
    }
    if (!routeWatchDns) {
        if (statusDetail) statusDetail->setText(T("Для этой сессии доменные маршруты не включены."));
        return;
    }
    dnsRetryCount = 0;
    if (statusDetail) statusDetail->setText(T("Перезапускаем маршрутизацию по доменам…"));
    if (dns_helper) {
        helperRestartRequested = true;
        stop_dns_helper();
    } else {
        start_dns_helper();
    }
}

void MainWindow::show_route_diagnostics()
{
#ifdef Q_OS_WIN
    if (diagJob) return;
    bool accepted = false;
    const QString input = QInputDialog::getText(this, T("Диагностика маршрутизации"),
        T("Введите домен, URL или IP из проблемного запроса:"), QLineEdit::Normal, QString(), &accepted).trimmed();
    if (!accepted) return;
    const QHostAddress literal(input);
    const QString host = literal.isNull() ? SplitRules::canonical_domain(input) : literal.toString();
    if (host.isEmpty() || host.startsWith(QStringLiteral("*."))) {
        QMessageBox::warning(this, T("Диагностика"), T("Укажите конкретный домен или IP, без маски."));
        return;
    }
    QFile context(routeContextPath);
    QJsonObject data;
    if (!routeContextPath.isEmpty() && context.open(QIODevice::ReadOnly))
        data = QJsonDocument::fromJson(context.readAll()).object();
    const int tunnel = data.value(QStringLiteral("sessionId")).toString() == routeSession
        ? data.value(QStringLiteral("tunnelIfIndex")).toInt() : 0;
    const QString session = routeSession;
    const QString header = T("Режим: %1\nИнтерфейс туннеля: %2\nДоменные маршруты: %3\n%4\n\n")
        .arg(routeMode.isEmpty() ? QStringLiteral("—") : routeMode, tunnel > 0 ? QString::number(tunnel) : QStringLiteral("—"),
             !routeWatchDns ? T("не запрошены") : dnsReady ? T("помощник готов") : T("готовность не подтверждена"),
             systemDnsStatus.isEmpty() ? T("DNS: настройки интерфейсов ниже") : systemDnsStatus);
    const auto quote = [](QString value) { return QStringLiteral("'") + value.replace(QLatin1Char('\''), QStringLiteral("''")) + QLatin1Char('\''); };
    const QString script = QStringLiteral(
        "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$ErrorActionPreference='Stop';"
        "$n=%1;$tun=%2;$literal=%3;"
        "Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses.Count -gt 0} | ForEach-Object {"
        "'DNS if=' + $_.InterfaceIndex + ' ' + $_.InterfaceAlias + ': ' + ($_.ServerAddresses -join ', ')};"
        "if($literal){$ips=@($n)}else{$ips=@(foreach($type in 'A','AAAA'){"
        "try{Resolve-DnsName -Name $n -Type $type -DnsOnly -QuickTimeout -ErrorAction Stop | "
        "Where-Object {$_.Type -in 'A','AAAA' -and $_.IPAddress} | ForEach-Object {$_.IPAddress}}"
        "catch{ 'DNS-' + $type + ': ' + $_.Exception.Message | Write-Host }} | Sort-Object -Unique)};"
        "foreach($ip in $ips){try{"
        "$route=Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop | Where-Object {$_.DestinationPrefix} | Select-Object -First 1;"
        "if(!$route){$ip + ': NO_ROUTE';continue};"
        "$ip + ' -> ' + $(if($tun -gt 0 -and $route.InterfaceIndex -eq $tun){'VPN'}else{$route.InterfaceAlias}) + "
        "' (if=' + $route.InterfaceIndex + ', ' + $route.DestinationPrefix + ', next=' + $route.NextHop + ')'}"
        "catch{$ip + ': ' + $_.Exception.Message}};"
        "$names=@(Get-DnsClientCache -Type A -ErrorAction SilentlyContinue | Where-Object {$ips -contains $_.Data} | "
        "ForEach-Object {$_.Entry} | Sort-Object -Unique);"
        "if($names.Count){'имена в кэше для этих адресов: ' + ($names -join ', ')}"
        ).arg(quote(host), QString::number(tunnel), literal.isNull() ? QStringLiteral("$false") : QStringLiteral("$true"));
    auto* job = new QProcess(this);
    diagJob = job;
    job->setProcessChannelMode(QProcess::MergedChannels);
    const auto finish = [this, job, session, header, host](bool ok) {
        if (diagJob != job) return;
        const QString output = QString::fromUtf8(job->readAll()).trimmed();
        diagJob = nullptr;
        job->deleteLater();
        if (quitting) return;
        QDialog dialog(this);
        dialog.setWindowTitle(T("Диагностика: %1").arg(host));
        dialog.resize(780, 500);
        auto* layout = new QVBoxLayout(&dialog);
        auto* text = new QPlainTextEdit(&dialog);
        text->setReadOnly(true);
        text->setPlainText(header + (session != routeSession ? T("Сессия поменялась во время проверки. Повторите замер.\n\n") : QString())
                           + (ok ? QString() : T("Проверка не завершена.\n"))
                           + output + T("\n\nЭто маршруты IP, полученных системным DNS. Для запроса из браузера можно проверить его фактический IP отдельно."));
        layout->addWidget(text);
        auto* close = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        connect(close, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(close);
        dialog.exec();
    };
    connect(job, &QProcess::finished, this, [finish](int code, QProcess::ExitStatus state) { finish(code == 0 && state == QProcess::NormalExit); });
    connect(job, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError e) { if (e == QProcess::FailedToStart) finish(false); });
    QTimer::singleShot(20000, job, [job]() { if (job->state() != QProcess::NotRunning) job->kill(); });
    const QString powershell = QDir(qEnvironmentVariable("SystemRoot")).filePath(QStringLiteral("System32/WindowsPowerShell/v1.0/powershell.exe"));
    const auto* raw = reinterpret_cast<const char*>(script.utf16()); // Windows is little-endian.
    const QString encoded = QString::fromLatin1(QByteArray(raw, script.size() * 2).toBase64());
    job->start(powershell, {QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"), QStringLiteral("-EncodedCommand"), encoded});
#endif
}

/* Смена языка на лету: Qt присылает LanguageChange после установки
 * переводчика. Перерисовываем и .ui-подписи, и пункты, созданные в коде. */
void MainWindow::changeEvent(QEvent* event)
{
    /* Во время замены переводчиков Qt рассылает LanguageChange синхронно;
     * если обрабатывать его прямо в этот момент, обработчик работает поверх
     * ещё не завершённой замены и приложение падает. Пропускаем — после
     * установки языка интерфейс перерисовывается явно. */
    if (event->type() == QEvent::LanguageChange) {
        if (!Translations::switchingLanguage()) {
            retranslateCustomTexts();
        }
    }
    QMainWindow::changeEvent(event);
}

/* Пересоздание окна после смены языка: новый экземпляр строится уже с новым
 * переводчиком, поэтому все подписи сразу на нужном языке. */
/* Показать окно, если оно свёрнуто, скрыто в трей или за другими окнами. */
void MainWindow::bringToFront()
{
    if (m_trayIcon) m_trayIcon->show();
    showNormal();
    setWindowState((windowState() & ~Qt::WindowMinimized) | Qt::WindowActive);
    raise();
    activateWindow();
}

void MainWindow::rebuildWindow()
{
    Logger::instance().addMessage(QStringLiteral("LANG: creating new window"));
    MainWindow* fresh = new MainWindow(nullptr, m_useTray, activeProfile);
    Logger::instance().addMessage(QStringLiteral("LANG: new window created"));
    fresh->show();
    Logger::instance().addMessage(QStringLiteral("LANG: new window shown"));

    /* Старое окно НЕ удаляем: удаление работающего окна с таймерами и
     * сигналами роняет программу (проверено журналом: падение наступает
     * сразу после hide()). Останавливаем его таймеры, отключаем сигналы и
     * оставляем скрытым до выхода из программы. */
    for (QTimer* t : findChildren<QTimer*>())
        t->stop();
    disconnect(this, nullptr, nullptr, nullptr);
    hide();
    if (m_trayIcon) m_trayIcon->hide();
    Logger::instance().addMessage(QStringLiteral("LANG: old window retired"));
}

void MainWindow::retranslateAfterLanguageChange()
{
    retranslateCustomTexts();
}

bool MainWindow::event(QEvent* e)
{
    if ((e->type() == QEvent::WindowActivate || e->type() == QEvent::FocusIn)
        && !m_pendingLanguageCode.isNull()) {
        QTimer::singleShot(0, this, [this]() { applyPendingLanguage(); });
    }
    return QMainWindow::event(e);
}

void MainWindow::pollPendingLanguage(int attempt)
{
    /* Ждём, пока меню закроется: пока открыт всплывающий виджет, Qt крутит
     * свой цикл, и перерисовка внутри него роняет программу. */
    if (m_pendingLanguageCode.isNull())
        return;
    if ((QApplication::activePopupWidget() || QApplication::activeModalWidget())
        && attempt < 100) {
        QTimer::singleShot(50, this, [this, attempt]() { pollPendingLanguage(attempt + 1); });
        return;
    }
    applyPendingLanguage();
}

void MainWindow::applyPendingLanguage()
{
    if (m_pendingLanguageCode.isNull())
        return;
    const QString code = m_pendingLanguageCode;
    m_pendingLanguageCode.clear();
    Logger::instance().addMessage(QStringLiteral("LANG: applying after menu closed"));
    const QString used = Translations::install(*qApp,
        code.isEmpty() ? Translations::systemCode() : code);
    retranslateCustomTexts();
    Logger::instance().addMessage(T("Язык интерфейса: %1")
        .arg(Translations::displayName(used)));
}

void MainWindow::retranslateCustomTexts()
{
    /* Меню и действия: переводим по сохранённым исходным подписям. */
    if (actionHelp) actionHelp->setText(T("Справка"));
    if (actionAutostart) actionAutostart->setText(T("Запускать при входе в систему"));
    if (actionCheckUpdates) actionCheckUpdates->setText(T("Проверить обновления…"));
    if (splitRulesButton) splitRulesButton->setText(T("Правила…"));
    if (profileSwitchMenu) profileSwitchMenu->setTitle(T("Переключить профиль"));
    if (actionConnectOnStart) actionConnectOnStart->setText(T("Подключаться при запуске"));
    if (actionUpdateCatalog) actionUpdateCatalog->setText(T("Обновить каталог RockBlack…"));
    if (actionRestartRouting) actionRestartRouting->setText(T("Перезапустить маршрутизацию"));
    if (actionRestoreNetwork) actionRestoreNetwork->setText(T("Восстановить сеть"));
    if (actionDiagnostics) actionDiagnostics->setText(T("Диагностика маршрутизации…"));
    if (actionOpenCatalog) actionOpenCatalog->setText(T("Открыть папку каталога"));
    if (actionExportProfile) actionExportProfile->setText(T("Экспорт профиля в файл…"));
    if (actionImportProfile) actionImportProfile->setText(T("Импорт профиля из файла…"));
    if (actionRemoveProfile) actionRemoveProfile->setText(T("Удалить профиль"));
    if (actionRenameProfile) actionRenameProfile->setText(T("Переименовать профиль…"));
    if (actionDuplicateProfile) actionDuplicateProfile->setText(T("Дублировать профиль"));
    if (actionCiscoImport) actionCiscoImport->setText(T("Импортировать профиль Cisco…"));
    if (actionDefaultProfile) {
#ifdef Q_OS_WIN
        actionDefaultProfile->setText(T("Использовать при входе в Windows"));
#else
        actionDefaultProfile->setText(T("Использовать при автозапуске"));
#endif
    }
#ifdef Q_OS_WIN
    if (actionDoh) actionDoh->setText(T("Разрешать имена через DNS-over-HTTPS"));
#endif
    /* Элементы из .ui: только действия и меню. Виджеты трогать нельзя —
     * часть из них удаляется при перестройке окна. */
    if (ui->menuFile) ui->menuFile->setTitle(QCoreApplication::translate("MainWindow", "&Файл"));
    if (ui->menuProfiles) ui->menuProfiles->setTitle(QCoreApplication::translate("MainWindow", "&Профили"));
    if (ui->menuHelp) ui->menuHelp->setTitle(QCoreApplication::translate("MainWindow", "&Справка"));
    if (ui->menuView) ui->menuView->setTitle(QCoreApplication::translate("MainWindow", "&Вид"));
    if (ui->menuSettings) ui->menuSettings->setTitle(QCoreApplication::translate("MainWindow", "&Настройки"));
    if (ui->menuLog_Level) ui->menuLog_Level->setTitle(QCoreApplication::translate("MainWindow", "Уровень журнала"));
    if (ui->actionQuit) ui->actionQuit->setText(QCoreApplication::translate("MainWindow", "В&ыход"));
    if (ui->actionAbout) ui->actionAbout->setText(QCoreApplication::translate("MainWindow", "&О программе"));
    if (ui->actionMinimize) ui->actionMinimize->setText(QCoreApplication::translate("MainWindow", "С&вернуть"));
    if (ui->actionRestore) ui->actionRestore->setText(QCoreApplication::translate("MainWindow", "&Восстановить"));
    if (ui->actionNewProfile) ui->actionNewProfile->setText(QCoreApplication::translate("MainWindow", "&Новый профиль"));
    if (ui->actionEditSelectedProfile) ui->actionEditSelectedProfile->setText(QCoreApplication::translate("MainWindow", "&Изменить профиль"));
    if (ui->actionRemoveSelectedProfile) ui->actionRemoveSelectedProfile->setText(QCoreApplication::translate("MainWindow", "&Удалить профиль"));
    if (ui->actionLogWindow) ui->actionLogWindow->setText(QCoreApplication::translate("MainWindow", "Окно &журнала"));
    if (ui->actionMinimizeToTheNotificationArea) ui->actionMinimizeToTheNotificationArea->setText(QCoreApplication::translate("MainWindow", "Сворачивать в &область уведомлений"));
    if (ui->actionMinimizeTheApplicationInsteadOfClosing) ui->actionMinimizeTheApplicationInsteadOfClosing->setText(QCoreApplication::translate("MainWindow", "Сворачивать вместо &закрытия"));
    if (ui->actionStartMinimized) ui->actionStartMinimized->setText(QCoreApplication::translate("MainWindow", "Запускать &свёрнутым"));
    if (ui->actionLicense) ui->actionLicense->setText(QCoreApplication::translate("MainWindow", "&Лицензия и сборка"));
    if (ui->actionSingleInstanceMode) ui->actionSingleInstanceMode->setText(QCoreApplication::translate("MainWindow", "&Один экземпляр программы"));
    if (ui->actionNewProfileAdvanced) ui->actionNewProfileAdvanced->setText(QCoreApplication::translate("MainWindow", "Новый профиль (&расширенный)"));
    if (ui->actionError) ui->actionError->setText(QCoreApplication::translate("MainWindow", "Ошибка"));
    if (ui->actionInfo) ui->actionInfo->setText(QCoreApplication::translate("MainWindow", "Информация"));
    if (ui->actionDebug) ui->actionDebug->setText(QCoreApplication::translate("MainWindow", "Отладка"));
    if (ui->actionTrace) ui->actionTrace->setText(QCoreApplication::translate("MainWindow", "Трассировка"));
    /* Пункты, созданные в коде: контекст NeoRoute (функция T). */
    if (languageMenu) {
        const QString langTitle = T("Язык");
        languageMenu->setTitle(langTitle);
        if (languageMenu->menuAction())
            languageMenu->menuAction()->setText(langTitle);
    }
    if (m_systemLanguageAction)
        m_systemLanguageAction->setText(T("По языку системы"));

    if (ui->menuFile) ui->menuFile->setTitle(T("&Файл"));
    if (ui->menuView) ui->menuView->setTitle(T("&Вид"));
    if (ui->menuSettings) ui->menuSettings->setTitle(T("&Настройки"));
    if (ui->menuHelp) ui->menuHelp->setTitle(T("&Справка"));
    if (ui->menuProfiles) ui->menuProfiles->setTitle(T("&Профили"));
    if (ui->serverLabel) ui->serverLabel->setText(T("Сервер:"));
    if (ui->connectionButton) ui->connectionButton->setText(connectionState == STATUS_CONNECTED ? T("Отключить") : T("Подключить"));
    if (ui->viewLogButton) ui->viewLogButton->setText(T("Журнал"));
    if (m_detailsButton) m_detailsButton->setText(T("Детали соединения"));
    /* Кнопки и подписи, которые точно живы (построены в новом интерфейсе). */
    if (ui->serverListControl) ui->serverListControl->setText(QCoreApplication::translate("MainWindow", "Изменить"));
    if (ui->serverLabel) ui->serverLabel->setText(QCoreApplication::translate("MainWindow", "Сервер:"));
    if (ui->viewLogButton) ui->viewLogButton->setText(QCoreApplication::translate("MainWindow", "Журнал"));

    if (statusDetail) statusDetail->setAccessibleName(T("Состояние и сообщения соединения"));
    if (routeSummary) routeSummary->setAccessibleName(T("Режим маршрутизации"));


    if (statusLabel) {
        switch (connectionState) {
        case STATUS_CONNECTED: statusLabel->setText(T("Подключено")); break;
        case STATUS_CONNECTING: statusLabel->setText(T("Подключение…")); break;
        case STATUS_DISCONNECTING: statusLabel->setText(T("Отключение…")); break;
        default: statusLabel->setText(T("Отключено")); break;
        }
    }
    if (ui->connectionButton) {
        ui->connectionButton->setText(connectionState == STATUS_CONNECTED ? T("Отключить")
                                                                          : T("Подключить"));
    }
    updateRoutingSummary();
}

void MainWindow::on_help_triggered()
{
    NeoHelpDialog dialog(this);
    dialog.exec();
}

void MainWindow::setup_modern_layout()
{
    QWidget* central = ui->centralWidget;
    if (central == nullptr) {
        return;
    }

    setMaximumSize(QWIDGETSIZE_MAX, QWIDGETSIZE_MAX);
    setMinimumSize(380, 350);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    OcSettings settings;
    const QSize saved = settings.value(QStringLiteral("MainWindow/size")).toSize();
    resize(saved.isValid() && saved.width() >= 380 ? saved : QSize(570, 430));

    /* Build a brand new central widget; the old one (with tabs) is removed afterwards */
    auto* newCentral = new QWidget(this);
    auto* root = new QVBoxLayout(newCentral);
    root->setContentsMargins(16, 14, 16, 14);
    root->setSpacing(12);

    /* ---- hero card: status, server, connect ---- */
    auto* heroCard = new QFrame(newCentral);
    heroCard->setObjectName(QStringLiteral("card"));
    auto* hero = new QVBoxLayout(heroCard);
    hero->setContentsMargins(22, 18, 22, 18);
    hero->setSpacing(10);

    ui->iconLabel->setFixedSize(56, 56);
    ui->iconLabel->setScaledContents(true);
    hero->addWidget(ui->iconLabel, 0, Qt::AlignHCenter);

    this->statusLabel = new QLabel(T("Отключено"), heroCard);
    this->statusLabel->setObjectName(QStringLiteral("statusLabel"));
    this->statusLabel->setAlignment(Qt::AlignCenter);
    hero->addWidget(this->statusLabel);
    statusDetail = new QLabel(heroCard);
    statusDetail->setObjectName(QStringLiteral("statusDetail"));
    statusDetail->setWordWrap(true);
    statusDetail->setAlignment(Qt::AlignCenter);
    statusDetail->setAccessibleName(T("Состояние и сообщения соединения"));
    hero->addWidget(statusDetail);

    auto* serverRow = new QHBoxLayout();
    serverRow->setSpacing(8);
    ui->serverLabel->setText(T("Сервер"));
    serverRow->addWidget(ui->serverLabel);
    ui->serverList->setMinimumHeight(34);
    serverRow->addWidget(ui->serverList, 1);
    serverRow->addWidget(ui->serverListControl);
    hero->addLayout(serverRow);
    routeSummary = new QLabel(heroCard);
    routeSummary->setObjectName(QStringLiteral("splitSummary"));
    routeSummary->setWordWrap(true);
    routeSummary->setAccessibleName(T("Режим маршрутизации"));
    /* Кнопка открывает те же настройки правил туннеля, что и в профиле:
     * раньше справа от строки режима было пустое место. */
    auto* summaryRow = new QHBoxLayout();
    summaryRow->setSpacing(8);
    summaryRow->addWidget(routeSummary, 1);
    splitRulesButton = new QPushButton(T("Правила…"), heroCard);
    splitRulesButton->setObjectName(QStringLiteral("inlineButton"));
    splitRulesButton->setCursor(Qt::PointingHandCursor);
    splitRulesButton->setMinimumHeight(30);
    splitRulesButton->setIcon(tunnelRulesIcon(splitRulesButton));
    splitRulesButton->setIconSize(QSize(16, 16));
    splitRulesButton->setToolTip(T("Открыть правила туннеля для выбранного профиля"));
    connect(splitRulesButton, &QPushButton::clicked, this, &MainWindow::open_tunnel_rules);
    summaryRow->addWidget(splitRulesButton, 0);
    hero->addLayout(summaryRow);

    auto* buttons = new QHBoxLayout();
    buttons->setSpacing(8);
    ui->connectionButton->setMinimumHeight(42);
    ui->connectionButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    buttons->addWidget(ui->connectionButton, 3);
    ui->viewLogButton->setMinimumHeight(42);
    buttons->addWidget(ui->viewLogButton, 1);
    hero->addLayout(buttons);

    root->addWidget(heroCard);

    /* ---- stats card: address, DNS, ciphers, traffic ---- */
    auto* statsCard = new QFrame(newCentral);
    statsCard->setObjectName(QStringLiteral("card"));
    auto* grid = new QGridLayout(statsCard);
    grid->setContentsMargins(20, 16, 20, 16);
    grid->setHorizontalSpacing(18);
    grid->setVerticalSpacing(10);

    const auto add_pair = [&grid](int row, int col, const QString& title, QWidget* value, QWidget* parent) {
        auto* caption = new QLabel(title, parent);
        caption->setObjectName(QStringLiteral("caption"));
        grid->addWidget(caption, row, col * 2);
        value->setObjectName(QStringLiteral("value"));
        grid->addWidget(value, row, col * 2 + 1);
    };

    ui->ipV4LabelText->setText(T("IP-адрес"));
    ui->dnsLabelText->setText(T("DNS"));
    ui->cipherCSTPLabelText->setText(T("Шифр"));
    ui->cipherDTLSLabelText->setText(T("Шифр DTLS"));
    ui->downloadLabelText->setText(T("Принято"));
    ui->uploadLaberText->setText(T("Отправлено"));

    add_pair(0, 0, T("IP-адрес"), ui->ipV4Label, statsCard);
    add_pair(0, 1, T("DNS"), ui->dnsLabel, statsCard);
    add_pair(1, 0, T("Шифр"), ui->cipherCSTPLabel, statsCard);
    add_pair(1, 1, T("Шифр DTLS"), ui->cipherDTLSLabel, statsCard);
    add_pair(2, 0, T("Принято"), ui->downloadLabel, statsCard);
    add_pair(2, 1, T("Отправлено"), ui->uploadLabel, statsCard);
    add_pair(3, 0, T("IPv6"), ui->ipV6Label, statsCard);

    auto* details = new QToolButton(newCentral);
    m_detailsButton = details;
    details->setText(T("Детали соединения"));
    details->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    details->setArrowType(Qt::RightArrow);
    details->setCheckable(true);
    details->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    root->addWidget(details);
    root->addWidget(statsCard);
    statsCard->hide();
    connect(details, &QToolButton::toggled, statsCard, [details, statsCard](bool shown) {
        details->setArrowType(shown ? Qt::DownArrow : Qt::RightArrow);
        statsCard->setVisible(shown);
    });
    root->addStretch(1);

    this->setCentralWidget(newCentral);
    /* Старый центральный виджет НЕ удаляем: он содержит вкладки, на которые
     * ссылается ui->tabWidget. Если его удалить, сгенерированный
     * ui->retranslateUi() обращается к нулевому указателю и программа падает
     * при смене языка. Скрываем и оставляем жить — стоит несколько килобайт. */
    central->hide();
    central->setParent(this);
    ui->centralWidget = newCentral;
}
