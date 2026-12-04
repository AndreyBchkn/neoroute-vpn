#pragma once

#include <QStringList>

class QSettings;

namespace BrandingMigration {

struct DataRoot {
    QString destination;
    QStringList legacyDirectories; // Highest-priority legacy directory first.
};

// Called by the primary interactive instance, before opening app settings or data.
void run();

// Isolated migration core; also usable with temporary INI stores and directories.
// Synchronizes the completion marker only after the settings and file merge succeeds.
bool mergeOnce(QSettings& destination, const QList<QSettings*>& legacySettings,
    const QList<DataRoot>& dataRoots);

} // namespace BrandingMigration
