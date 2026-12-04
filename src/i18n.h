#pragma once

#include <QString>
#include <QStringList>

class QCoreApplication;

/* Работа с файлами переводов.
 *
 * Строки интерфейса лежат в каталоге `translations` рядом с программой
 * (macOS — Contents/Resources/translations). Список языков в настройках
 * строится по фактически найденным файлам `neoroute_<код>.qm`: положили
 * файл — язык появился, удалили — исчез. Файлы `.ts` (исходники перевода)
 * лежат там же и правятся вручную, `.qm` собирается из них `lrelease`.
 *
 * Английский подключается всегда как основа: если в выбранном языке
 * какие-то строки не переведены, они берутся из английского, а не из
 * исходного русского текста. */
namespace Translations {

/* Каталог с .qm/.ts. */
QString directory();

/* Языки, для которых есть neoroute_<код>.qm (включая английский). */
QStringList available();

/* Название языка для меню: «Русский», «English», «中文» … */
QString displayName(const QString& code);

/* Код языка из настроек или подобранный по системе. */
QString effectiveCode();

/* Язык системы, если для него есть файл, иначе "en". */
QString systemCode();

/* Подключает английскую основу и выбранный язык. Возвращает код, который
 * фактически применён. */
QString install(QCoreApplication& app, const QString& requestedCode);

/* Идёт замена переводчиков: обработчики LanguageChange должны молчать,
 * иначе они выполняются внутри замены и падают. */
bool switchingLanguage();

} // namespace Translations
