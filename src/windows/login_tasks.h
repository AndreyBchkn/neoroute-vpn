#pragma once

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QXmlStreamReader>
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>
#include <taskschd.h>
#include <wrl/client.h>

namespace LoginTasks {
using Microsoft::WRL::ComPtr;

struct Bstr {
    BSTR value;
    explicit Bstr(const QString& s) : value(SysAllocString(reinterpret_cast<const wchar_t*>(s.utf16()))) {}
    ~Bstr() { SysFreeString(value); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
};

inline QString userSid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    QByteArray data(static_cast<int>(bytes), '\0');
    const bool ok = GetTokenInformation(token, TokenUser, data.data(), bytes, &bytes);
    CloseHandle(token);
    LPWSTR text = nullptr;
    if (!ok || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid, &text)) return {};
    const QString sid = QString::fromWCharArray(text);
    LocalFree(text);
    return sid;
}

class Scheduler {
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ComPtr<ITaskFolder> folder;
    const QString sid = userSid();
    const QString exe = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    QSettings run{QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"), QSettings::NativeFormat};
    const QString login = QStringLiteral("NeoRoute VPN");
    const QString launch = QStringLiteral("NeoRoute VPN Launch");
    enum class State { Missing, Off, On, Error };

    // Never register an elevated action pointing to a build tree or portable copy.
    bool installed() const
    {
        PWSTR base = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &base))) return false;
        const QString expected = QDir(QString::fromWCharArray(base)).filePath(QStringLiteral("NeoRoute VPN/NeoRouteVPN.exe"));
        CoTaskMemFree(base);
        return QDir::fromNativeSeparators(exe).compare(expected, Qt::CaseInsensitive) == 0
            && QFileInfo(exe).canonicalFilePath().compare(expected, Qt::CaseInsensitive) == 0;
    }

    State state(const QString& name) const
    {
        if (!folder || sid.isEmpty()) return State::Error;
        ComPtr<IRegisteredTask> task;
        const HRESULT hr = folder->GetTask(Bstr(name).value, task.GetAddressOf());
        if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) return State::Missing;
        if (FAILED(hr)) return State::Error;
        BSTR xml = nullptr;
        if (FAILED(task->get_Xml(&xml))) return State::Error;
        QXmlStreamReader reader(QString::fromWCharArray(xml));
        SysFreeString(xml);
        QString owner, command;
        while (!reader.atEnd()) {
            reader.readNext();
            if (!reader.isStartElement()) continue;
            if (reader.name() == QStringLiteral("Principal")) {
                while (reader.readNextStartElement()) {
                    if (reader.name() == QStringLiteral("UserId")) owner = reader.readElementText();
                    else reader.skipCurrentElement();
                }
            } else if (reader.name() == QStringLiteral("Command")) {
                command = reader.readElementText().remove(QLatin1Char('"'));
            }
        }
        VARIANT_BOOL enabled = VARIANT_FALSE;
        if (reader.hasError() || owner != sid || command.compare(exe, Qt::CaseInsensitive) != 0
            || FAILED(task->get_Enabled(&enabled))) return State::Error;
        return enabled == VARIANT_TRUE ? State::On : State::Off;
    }

    bool configure(const QString& name, bool enabled, bool connectOnStart)
    {
        const State current = state(name);
        if (current == State::Error) return false;
        if (!enabled) return current == State::Missing || SUCCEEDED(folder->DeleteTask(Bstr(name).value, 0));
        if (!installed()) return false;
        const bool atLogin = name == login;
        const QString trigger = atLogin
            ? QStringLiteral("<LogonTrigger><UserId>%1</UserId></LogonTrigger>").arg(sid) : QString();
        const QString args = !atLogin ? QString() : (connectOnStart
            ? QStringLiteral("<Arguments>--connect --autostart</Arguments>")
            : QStringLiteral("<Arguments>--autostart</Arguments>"));
        const QString xml = QStringLiteral(
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            "<Triggers>%1</Triggers><Principals><Principal id=\"Owner\"><UserId>%2</UserId>"
            "<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel>"
            "</Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
            "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
            "<AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"
            "</Settings><Actions Context=\"Owner\"><Exec><Command>%3</Command>%4</Exec></Actions></Task>")
            .arg(trigger, sid, exe.toHtmlEscaped(), args);
        VARIANT empty{};
        ComPtr<IRegisteredTask> task;
        return SUCCEEDED(folder->RegisterTask(Bstr(name).value, Bstr(xml).value,
            current == State::Missing ? TASK_CREATE : TASK_UPDATE, empty, empty,
            TASK_LOGON_INTERACTIVE_TOKEN, empty, task.GetAddressOf()));
    }

public:
    Scheduler()
    {
        if (FAILED(init) && init != RPC_E_CHANGED_MODE) return;
        ComPtr<ITaskService> scheduler;
        VARIANT empty{};
        if (SUCCEEDED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                IID_ITaskService, reinterpret_cast<void**>(scheduler.GetAddressOf())))
            && SUCCEEDED(scheduler->Connect(empty, empty, empty, empty)))
            scheduler->GetFolder(Bstr(QStringLiteral("\\")).value, folder.GetAddressOf());
    }
    ~Scheduler() { folder.Reset(); if (SUCCEEDED(init)) CoUninitialize(); }
    Scheduler(const Scheduler&) = delete;
    Scheduler& operator=(const Scheduler&) = delete;

    bool enabled() const { return state(login) == State::On; }
    bool setLogin(bool enabled, bool connectOnStart)
    {
        if (!configure(login, enabled, connectOnStart)) return false;
        run.remove(login);
        run.sync();
        return run.status() == QSettings::NoError;
    }
    bool install(bool connectOnStart)
    {
        if (!configure(launch, true, false)) return false;
        const State old = state(login);
        if (old == State::Error) return false;
        const QString legacy = run.value(login).toString();
        if (old == State::On || (old == State::Missing && !legacy.isEmpty()))
            return setLogin(true, legacy.isEmpty() ? connectOnStart : legacy.contains(QStringLiteral("--connect")));
        return true;
    }
    bool uninstall()
    {
        const bool removed = configure(launch, false, false);
        return configure(login, false, false) && removed;
    }
};
} // namespace LoginTasks
