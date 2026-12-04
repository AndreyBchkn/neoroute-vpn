#pragma once

#include <QCoreApplication>
#include <QString>

/* Единая точка перевода строк интерфейса.
 *
 * Почему не tr(): контекст перевода у tr() — это класс, в котором он вызван.
 * Строки из .cpp попадали в каталог под одним классом, а вызывались из
 * другого (например, из MainWindow при определении в SplitRules), и перевод
 * молча не применялся. Здесь контекст всегда один — "NeoRoute", поэтому
 * строка находится гарантированно, а .ts собирается без догадок. */
inline QString T(const char* source)
{
    return QCoreApplication::translate("NeoRoute", source);
}
