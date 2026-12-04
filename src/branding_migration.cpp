#include "branding_migration.h"

#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QSettings>
#include <QStandardPaths>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

namespace BrandingMigration {
namespace {

const QString completionKey = QStringLiteral("Migration/NeoRouteBrandingV1Complete");

// A source file may be ordinary, absent, or a link/reparse point we must not
// traverse. Treat a directory read/access error differently from absence so it
// cannot silently mark migration complete on a transient error.
enum class Entry { Missing, Directory, File, Other, Inaccessible };

Entry entryType(const QString& path)
{
#ifdef Q_OS_WIN
    const QString native = QDir::toNativeSeparators(path);
    const DWORD attributes = GetFileAttributesW(reinterpret_cast<LPCWSTR>(native.utf16()));
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
            ? Entry::Missing : Entry::Inaccessible;
    }
    if (attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) {
        return Entry::Other;
    }
    return attributes & FILE_ATTRIBUTE_DIRECTORY ? Entry::Directory : Entry::File;
#else
    const QFileInfo info(path);
    if (info.isSymLink()) {
        return Entry::Other;
    }
    if (info.isDir()) {
        return Entry::Directory;
    }
    if (info.isFile()) {
        return Entry::File;
    }
    return info.exists() ? Entry::Other : Entry::Missing;
#endif
}

bool directoryReadable(const QString& path)
{
#ifdef Q_OS_WIN
    const QString native = QDir::toNativeSeparators(path);
    const HANDLE handle = CreateFileW(reinterpret_cast<LPCWSTR>(native.utf16()),
        FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool regularDirectory = GetFileInformationByHandle(handle, &info)
        && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    CloseHandle(handle);
    return regularDirectory;
#else
    const QFileInfo info(path);
    return info.isReadable() && info.isExecutable();
#endif
}

bool mergeDirectory(const QString& from, const QString& to, int depth = 0)
{
    const auto source = entryType(from);
    if (source != Entry::Directory) {
        return source != Entry::Inaccessible;
    }
    const auto target = entryType(to);
    if (target == Entry::Inaccessible) {
        return false;
    }
    if (target == Entry::File || target == Entry::Other) {
        return true; // Keep existing conflicts, and never write through links.
    }
    if (depth >= 64 || !directoryReadable(from)
        || (target == Entry::Missing && !QDir().mkpath(to))) {
        return false;
    }

    const QDir sourceDir(from);
    const QDir targetDir(to);
    bool ok = true;
    const auto names = sourceDir.entryList(QDir::AllEntries | QDir::NoDotAndDotDot
        | QDir::Hidden | QDir::System);
    for (const QString& name : names) {
        const QString sourcePath = sourceDir.filePath(name);
        const QString targetPath = targetDir.filePath(name);
        switch (entryType(sourcePath)) {
        case Entry::Directory:
            ok = mergeDirectory(sourcePath, targetPath, depth + 1) && ok;
            break;
        case Entry::File:
            // QFile::copy never overwrites an existing file, even if it appeared
            // between the existence check and copy. No files are moved/deleted.
            if (entryType(targetPath) == Entry::Missing && !QFile::copy(sourcePath, targetPath)) {
                ok = false;
            } else if (entryType(targetPath) == Entry::Inaccessible) {
                ok = false;
            }
            break;
        case Entry::Missing:
        case Entry::Inaccessible:
            ok = false;
            break;
        case Entry::Other:
            break;
        }
    }
    return ok;
}

QString profileGroup(const QString& key)
{
    const auto slash = key.indexOf(QLatin1Char('/'));
    if (slash < 0 || !key.startsWith(QStringLiteral("server:"), Qt::CaseInsensitive)) {
        return {};
    }
    return key.left(slash);
}

#ifdef Q_OS_WIN
DataRoot windowsDataRoot(QStandardPaths::StandardLocation location)
{
    const QString destination = QStandardPaths::writableLocation(location);
    if (destination.isEmpty()) {
        return {};
    }
    // QStandardPaths adds <organization>/<application> to the Windows folder.
    const QDir base = QFileInfo(QFileInfo(destination).path()).dir();
    const QDir legacy(base.filePath(QStringLiteral("OpenConnect-GUI Team")));
    return { destination, {
        legacy.filePath(QStringLiteral("NeoRoute VPN")),
        legacy.filePath(QStringLiteral("OpenConnect VPN")),
        legacy.filePath(QStringLiteral("OpenConnect-GUI"))
    } };
}
#endif

} // namespace

bool mergeOnce(QSettings& destination, const QList<QSettings*>& legacySettings,
    const QList<DataRoot>& dataRoots)
{
    destination.sync();
    if (destination.status() != QSettings::NoError) {
        return false;
    }
    if (destination.value(completionKey).toBool()) {
        return true;
    }

    bool ok = true;
    for (QSettings* legacy : legacySettings) {
        legacy->sync();
        const auto keys = legacy->allKeys();
        if (legacy->status() != QSettings::NoError) {
            ok = false;
            continue;
        }

        for (const QString& key : keys) {
            if (key.compare(completionKey, Qt::CaseInsensitive) == 0 || destination.contains(key)) {
                continue;
            }
            // DPAPI uses the exact server string as optional entropy. Do not mix
            // fields (including certs or secrets) from two different endpoints
            // just because their profile names coincide. An incomplete legacy
            // group without a server is not a usable profile either.
            const QString group = profileGroup(key);
            if (!group.isEmpty()) {
                const QString serverKey = group + QStringLiteral("/server");
                const QString oldServer = legacy->value(serverKey).toString();
                if (oldServer.isEmpty() || (destination.contains(serverKey)
                    && destination.value(serverKey).toString() != oldServer)) {
                    continue;
                }
            }
            // Copy typed settings verbatim. In particular, do not decode or
            // re-encrypt DPAPI blobs, change gateways, or log values.
            destination.setValue(key, legacy->value(key));
        }
        if (legacy->status() != QSettings::NoError) {
            ok = false;
        }
    }
    destination.sync();
    ok = destination.status() == QSettings::NoError && ok;

    for (const DataRoot& root : dataRoots) {
        if (root.destination.isEmpty()) {
            ok = false;
            continue;
        }
        const auto brandParent = entryType(QFileInfo(root.destination).path());
        if (brandParent == Entry::Other || brandParent == Entry::File || brandParent == Entry::Inaccessible) {
            ok = false;
            continue;
        }
        for (const QString& legacy : root.legacyDirectories) {
            const auto legacyParent = entryType(QFileInfo(legacy).path());
            if (legacyParent == Entry::Inaccessible) {
                ok = false;
            } else if (legacyParent == Entry::Directory) {
                ok = mergeDirectory(legacy, root.destination) && ok;
            }
        }
    }
    if (!ok) {
        return false;
    }
    destination.setValue(completionKey, true);
    destination.sync();
    return destination.status() == QSettings::NoError;
}

void run()
{
#ifdef Q_OS_WIN
    const QString hkcu = QStringLiteral("HKEY_CURRENT_USER\\Software\\");
    QSettings destination(hkcu + QStringLiteral("NeoRoute\\NeoRoute VPN"), QSettings::NativeFormat);
    destination.sync();
    if (destination.value(completionKey).toBool() && destination.status() == QSettings::NoError) {
        return;
    }

    const DataRoot local = windowsDataRoot(QStandardPaths::AppLocalDataLocation);
    const DataRoot roaming = windowsDataRoot(QStandardPaths::AppDataLocation);
    // QtSingleApplication elects a primary per executable path / session. Also
    // serialize migration itself per user across different sessions/installations.
    const auto brandParent = entryType(QFileInfo(local.destination).path());
    const auto localRoot = entryType(local.destination);
    if (local.destination.isEmpty() || (brandParent != Entry::Directory && brandParent != Entry::Missing)
        || (localRoot != Entry::Directory && localRoot != Entry::Missing)
        || !QDir().mkpath(local.destination)) {
        qWarning("NeoRoute branding migration could not access its data directory.");
        return;
    }
    QLockFile lock(QDir(local.destination).filePath(QStringLiteral(".branding-migration.lock")));
    if (!lock.tryLock(0)) {
        qWarning("NeoRoute branding migration is already in progress or its lock is unavailable.");
        return;
    }

    const QString legacyOrg = hkcu + QStringLiteral("OpenConnect-GUI Team\\");
    QSettings previous(legacyOrg + QStringLiteral("NeoRoute VPN"), QSettings::NativeFormat);
    QSettings original(legacyOrg + QStringLiteral("OpenConnect-GUI"), QSettings::NativeFormat);
    QSettings intermediate(legacyOrg + QStringLiteral("OpenConnect VPN"), QSettings::NativeFormat);
    if (!mergeOnce(destination, { &previous, &original, &intermediate }, { roaming, local })) {
        qWarning("NeoRoute branding migration incomplete; it will retry on the next primary startup.");
    }
#endif
}

} // namespace BrandingMigration
