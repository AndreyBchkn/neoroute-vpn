#include "i18n.h"

#include <QApplication>
#include <QCoreApplication>
#include <QEvent>
#include <QObject>
#include <QDir>
#include <QFileInfo>
#include <QLibraryInfo>
#include <QLocale>
#include <QSettings>
#include <QTranslator>

namespace Translations {

namespace {

/* Родные названия языков — чтобы меню было понятно носителю. */
struct LanguageName
{
    const char* code;
    const char* native;
};

const LanguageName kNames[] = {
    {"en", "English"},
    {"ru", "Русский"},
    {"zh_CN", "中文（简体）"},
    {"es", "Español"},
    {"hi", "हिन्दी"},
    {"ar", "العربية"},
    {"pt", "Português"},
    {"fr", "Français"},
    {"de", "Deutsch"},
    {"ja", "日本語"},
    {"it", "Italiano"},
    {"tr", "Türkçe"},
    {"ko", "한국어"},
    {"uk", "Українська"},
};

QStringList searchDirs()
{
    QStringList dirs;
    const QString appDir = QCoreApplication::applicationDirPath();
    dirs << QDir(appDir + QStringLiteral("/translations")).absolutePath();
    // macOS: приложение в *.app/Contents/MacOS, переводы — в Contents/Resources
    dirs << QDir(appDir + QStringLiteral("/../Resources/translations")).absolutePath();
    dirs << QLibraryInfo::path(QLibraryInfo::TranslationsPath);
    return dirs;
}

QString findFile(const QString& fileName)
{
    for (const QString& dir : searchDirs()) {
        const QString path = QDir(dir).filePath(fileName);
        if (QFileInfo::exists(path))
            return path;
    }
    return QString();
}

/* Установленные ранее переводчики: при смене языка их надо снять, иначе они
 * копятся, и прежний язык продолжает перекрывать новый. */
QList<QTranslator*>* installedTranslators()
{
    static QList<QTranslator*> list;
    return &list;
}

QTranslator* load(const QString& fileName, QCoreApplication& app)
{
    const QString path = findFile(fileName);
    if (path.isEmpty())
        return nullptr;
    auto* translator = new QTranslator(&app);
    if (translator->load(path)) {
        app.installTranslator(translator);
        installedTranslators()->append(translator);
        return translator;
    }
    delete translator;
    return nullptr;
}

} // namespace

QString directory()
{
    return searchDirs().first();
}

QStringList available()
{
    QStringList codes;
    for (const QString& dir : searchDirs()) {
        const QDir d(dir);
        const QStringList files = d.entryList({QStringLiteral("neoroute_*.qm")}, QDir::Files);
        for (const QString& file : files) {
            const QString code = file.mid(9, file.size() - 9 - 3); // neoroute_XX.qm
            if (!code.isEmpty() && !codes.contains(code))
                codes << code;
        }
    }
    codes.sort();
    return codes;
}

QString displayName(const QString& code)
{
    for (const LanguageName& entry : kNames) {
        if (code == QLatin1String(entry.code))
            return QString::fromUtf8(entry.native);
    }
    return code;
}

QString systemCode()
{
    const QStringList codes = available();
    const QLocale locale = QLocale::system();
    QStringList candidates;
    candidates << locale.name()                      // ru_RU
               << locale.name().section(QLatin1Char('_'), 0, 0); // ru
    for (const QString& candidate : candidates) {
        if (codes.contains(candidate))
            return candidate;
    }
    // Язык системы без своего файла — основа на английском.
    return QStringLiteral("en");
}

QString effectiveCode()
{
    QSettings settings;
    const QString saved = settings.value(QStringLiteral("Settings/language")).toString();
    if (!saved.isEmpty() && available().contains(saved))
        return saved;
    return systemCode();
}

static QString installLocked(QCoreApplication& app, const QString& requestedCode);

namespace {
bool& switchingFlag()
{
    static bool flag = false;
    return flag;
}
} // namespace

/* Глушилка события LanguageChange: Qt рассылает его всем виджетам при установке
 * переводчика, и на этом программа падала. Мы перерисовываем сами, поэтому
 * событие приложению не нужно. */
class LanguageSwallower : public QObject
{
public:
    bool eventFilter(QObject* obj, QEvent* ev) override
    {
        if (ev->type() == QEvent::LanguageChange)
            return true;
        return QObject::eventFilter(obj, ev);
    }
};

static LanguageSwallower& swallower()
{
    static LanguageSwallower instance;
    return instance;
}

bool switchingLanguage()
{
    return switchingFlag();
}

QString install(QCoreApplication& app, const QString& requestedCode)
{
    switchingFlag() = true;
    qApp->installEventFilter(&swallower());
    const QString result = installLocked(app, requestedCode);
    qApp->removeEventFilter(&swallower());
    switchingFlag() = false;
    return result;
}

QString installLocked(QCoreApplication& app, const QString& requestedCode)
{
    for (QTranslator* old : *installedTranslators()) {
        QCoreApplication::removeTranslator(old);
        old->deleteLater();
    }
    installedTranslators()->clear();
    const QStringList codes = available();
    QString code = requestedCode;
    if (code.isEmpty() || !codes.contains(code))
        code = systemCode();

    /* Русский — исходный язык строк в коде: файл ему не нужен, иначе
     * английская основа перекрыла бы исходный текст. Для остальных языков
     * английский подключается первым и служит запасным: Qt ищет перевод по
     * последнему установленному, а при отсутствии строки берёт предыдущий. */
    if (code == QLatin1String("en")) {
        load(QStringLiteral("neoroute_en.qm"), app);
    } else if (code != QLatin1String("ru")) {
        load(QStringLiteral("neoroute_en.qm"), app);
        load(QStringLiteral("neoroute_%1.qm").arg(code), app);
    }

    // Стандартные пункты меню и кнопки диалогов берём из переводов Qt.
    const QString qtBase = QStringLiteral("qtbase_%1.qm").arg(code == QLatin1String("en")
                                                                  ? QStringLiteral("en")
                                                                  : code);
    load(qtBase, app);
    return code;
}

} // namespace Translations
