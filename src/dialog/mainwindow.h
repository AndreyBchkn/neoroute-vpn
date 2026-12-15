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

#include "common.h"
#include "OcSettings.h"

#include <QCoreApplication>
#include <QFutureWatcher>
#include <QElapsedTimer>
#include <QMainWindow>
#include <QMenu>
#include <QMutex>
#include <QSystemTrayIcon>
#include <QTimer>

#ifndef _WIN32
#include <cerrno>
#include <sys/socket.h>
#include <sys/types.h>
#include <memory>
#else
#include <winsock2.h>
#endif

#ifdef Q_OS_MACOS
#include "../macos/split_dns_service.h"
#endif
#ifdef Q_OS_WIN
#include "../windows/split_dns_win.h"
#endif

extern "C" {
#include <openconnect.h>
}

class LogDialog;
class QStateMachine;
class QTemporaryDir;
struct VpnSessionResult { QString error; bool transient = false; bool certRejected = false; QString certHash; };

namespace Ui {
class DnsProxy;
class QProcess;
class QLabel;
class QAction;

class MainWindow;
}
enum status_t {
    STATUS_DISCONNECTING,
    STATUS_DISCONNECTED,
    STATUS_CONNECTING,
    STATUS_CONNECTED
};

class DnsProxy;
class QProcess;
class QLabel;
class QAction;

class MainWindow : public QMainWindow {
    Q_OBJECT
protected:
    void changeEvent(QEvent* event) override;
    bool event(QEvent* event) override;

public:
    /* Запуск из автозапуска: только тогда действует «Запускать свёрнутым». */
    static void setLaunchedByAutostart(bool on);
    static bool isLaunchedByAutostart();

    explicit MainWindow(QWidget* parent = 0, bool useTray = false, const QString profileName = {});
    ~MainWindow();

    void updateStats(const struct oc_stats* stats, QString dtls);
    void reload_settings();
    void set_startup_connect(bool enabled);

    void vpn_status_changed(int connected,
        QString& dns,
        QString& ip,
        QString& ip6,
        QString& cstp_cipher,
        QString& dtls_cipher);

    int get_log_level();

public slots:
    void iconActivated(QSystemTrayIcon::ActivationReason reason);
    void statsChanged(QString, QString, QString);
    void changeStatus(int);

    void request_update_stats();

    void on_connectClicked();
    void on_disconnectClicked();

    void closeEvent(QCloseEvent* event) override;

    void on_actionAbout_triggered();

    void on_actionNewProfile_triggered();
    void on_actionNewProfileAdvanced_triggered();
    void on_actionEditSelectedProfile_triggered();
    void on_actionRemoveSelectedProfile_triggered();
    void on_actionRenameProfile_triggered();
    void on_actionDuplicateProfile_triggered();

    void on_actionLicense_triggered();

signals:
    void stats_changed_sig(QString, QString, QString);
    void vpn_ready_sig(QString dns, QString ip, QString ip6, QString cstp, QString dtls);
    void timeout(void);
    void readyToShutdown();

private slots:
    void createLogDialog();

private:

    static QString normalize_byte_size(uint64_t bytes);
    void createTrayIcon();

    void readSettings();
    void writeSettings();
    void sanitize_installed_profiles();
    void on_actionExportProfile_triggered();
    void on_actionImportProfile_triggered();
    QString writeHelperWrapper(const QString& path, const QString& sessionDir,
        const QString& scriptPath, const QStringList& args);
    QString helperVpnRequest(const QStringList& lines);
    void checkHelperVpn();

    /* we keep the fd instead of a pointer to vpninfo to avoid
     * any multithread issues */
    SOCKET cmd_fd;
    bool minimize_on_connect;
    Ui::MainWindow* ui;
    QTimer* timer;
    QTimer* helperVpnTimer = nullptr;
    QString helperVpnSession;
    QElapsedTimer helperVpnClock;
#ifdef Q_OS_MACOS
    /* Локальный split-DNS: адреса CDN выдаются браузеру только после того,
     * как маршрут через туннель подтверждён хелпером. */
    std::unique_ptr<neoroute::split_dns::Service> splitDns;
#endif
#ifdef Q_OS_WIN
    /* Windows-порт того же механизма: NRPT/DNS на 127.0.0.1 + маршрут до ответа. */
    std::unique_ptr<neoroute::split_dns_win::Service> splitDnsWin;
    void startSplitDnsWindows();
    void startSplitDnsWhenReady(int attempt = 0);
#endif
    void stopSplitDns();
    QAction* actionRenameProfile = nullptr;
    QAction* actionDuplicateProfile = nullptr;
    QFutureWatcher<VpnSessionResult> futureWatcher;
    status_t connectionState = STATUS_DISCONNECTED;
    QString activeProfile;
    QString activeRoutingSummary;
    int activeSplitMode = -1;
    QString pendingReconnect;
    bool quitting = false;
    bool changesPending = false;
    bool workerDone = true;
    bool startupAttempt = false;
    QString startupProfile;
    QString routeSession;
    QTemporaryDir* routeWork = nullptr;
    QString routeMode;
    QString routeContextPath;
    QStringList routeDomains;
    bool routeWatchDns = false;
    bool routeContextFailed = false;
    bool m_useTray = false;
    QString m_pendingLanguageCode;
    void applyPendingLanguage();
    void pollPendingLanguage(int attempt = 0);
    class QAction* m_systemLanguageAction = nullptr;
    class QAction* actionCheckUpdates = nullptr;
    class Updater* m_updater = nullptr;
    class QPushButton* splitRulesButton = nullptr;
    class QMenu* profileSwitchMenu = nullptr;
    QAction* actionRestoreNetwork = nullptr;
    class QLocalServer* m_vpnControl = nullptr;
    class QLocalSocket* m_releaseSocket = nullptr;
    class QLocalSocket* m_releaseRequest = nullptr;
    void* m_controlMarker = nullptr;
    bool m_connectPreparing = false;
    void closeVpnControlChannel();
    void finishVpnRelease();
    bool m_updateNoticeShown = false;
    bool m_manualUpdateCheck = false;
    bool dnsRestoreWarningShown = false;
    bool dnsRestoreDeferred = false;
    class QToolButton* m_detailsButton = nullptr;
    QHash<QString, QString> m_originalActionTexts;
    bool helperRestartRequested = false;
    QTimer* routeWatchdog = nullptr;
    void cancel_route_setup();
    void refresh_route_health();
    void requestQuit();
    void disconnectSession();
    void onSessionFinished();
    void completeDisconnect();
    void updateProfileUi();
    void updateRoutingSummary();
    void rebuildProfileSwitchMenu();
    void open_tunnel_rules();

    /* «Восстановить сеть»: снять правила NRPT, убрать наши туннельные
     * адаптеры, вернуть DHCP-DNS и сбросить кэш. */
    void networkRecovery();
    /* Фоновая уборка при старте: интерфейс не должен ждать PowerShell. */
    void cleanupLeftoverAdapters();
    void rememberStartupProfile();
    QString profileForStartup() const;
    void beginConnect();
    void on_help_triggered();
    void on_autostart_toggled(bool enabled);
    bool autostart_enabled() const;
    QLabel* statusLabel;
    QLabel* routeSummary = nullptr;
    QLabel* statusDetail = nullptr;
    QProcess* dns_helper = nullptr;
    QProcess* catalogJob = nullptr;
    QProcess* listsJob = nullptr;
    QTemporaryDir* dnsWork = nullptr;
    QString dnsStopPath;
    bool dnsReady = false;
    int dnsRetryCount = 0;
    QProcess* diagJob = nullptr;
    void restart_routing();
    void apply_doh_dns(bool enable);
    bool dnsWanted = false;
    bool dnsRestoreNeeded = false;
    bool dnsCleanupFailed = false;
    bool dnsApplied = false;
    QProcess* systemDnsJob = nullptr;
    QString systemDnsStatus;
    QString dnsJournalPath() const;
    QString nrptJournalPath() const;
    QAction* actionDoh = nullptr;
    void show_route_diagnostics();
    void start_dns_helper();
    void stop_dns_helper();
    void setup_modern_layout();
    QAction* actionHelp;
    QAction* actionAutostart;
    QAction* actionConnectOnStart = nullptr;
    QAction* actionDefaultProfile = nullptr;
    /* Пункты меню, созданные в коде: их подписи обновляются при смене языка. */
    QAction* actionUpdateCatalog = nullptr;
    QAction* actionRestartRouting = nullptr;
    QAction* actionDiagnostics = nullptr;
    QAction* actionOpenCatalog = nullptr;
    QAction* actionExportProfile = nullptr;
    QAction* actionImportProfile = nullptr;
    QAction* actionRemoveProfile = nullptr;
    QAction* actionCiscoImport = nullptr;
    QMenu* languageMenu = nullptr;
    void retranslateCustomTexts();
    void rebuildWindow();
public:
    void bringToFront();

    /* Аварийное восстановление DNS перед выключением/выходом Windows
     * и при старте, если остался незавершённый журнал. */
    bool emergencyDnsRestore();
    void shutdownPrepare();
    void startupNetworkRepair();
private:
    void repairOwnedNetwork(bool manual);
    bool m_networkRepairRunning = false;
    QString m_afterRepairProfile;
public:

    /* Общий канал между сессиями Windows: другая учётка просит освободить VPN,
     * мы отключаемся штатно (маршруты и DNS убираем сами) и отвечаем. */
    void startVpnControlChannel();
    bool ownsVpnControl() const;
    void beginConnectAfterRelease();
private:
public:
    void retranslateAfterLanguageChange();
    void try_startup_connect();
    bool startup_connect = false;
    int startup_attempts = 0;

    QString dns;
    QString ip;
    QString ip6;
    QString cstp_cipher;
    QString dtls_cipher;

    QStateMachine* m_appWindowStateMachine;
    QSystemTrayIcon* m_trayIcon;
    QMenu* m_trayIconMenu = nullptr;
    QMenu* m_trayIconMenuConnections;
    QAction* m_disconnectAction;
    QAction* m_minimizeAction;
    QAction* m_restoreAction;
    QAction* m_quitAction;
};

