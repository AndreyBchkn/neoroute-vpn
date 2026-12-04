// Изолированная проверка разбора правил NeoRoute. Не требует VPN и профиля.
#include "splitrules.h"

#include <QCoreApplication>
#include <QDebug>

static int failures = 0;

static void check(bool value, const char* what)
{
    if (!value) {
        ++failures;
        qWarning().noquote() << "FAIL:" << what;
    }
}

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);

    using namespace SplitRules;

    // Сети
    check(canonical_network("10.0.0.0/8") == "10.0.0.0/8", "10.0.0.0/8");
    check(canonical_network("142.250.1.5/15") == "142.250.0.0/15", "выравнивание по маске");
    check(canonical_network("10.0.0.0/0").isEmpty(), "маршрут по умолчанию запрещён");
    check(canonical_network("300.1.1.1/24").isEmpty(), "октет > 255");
    check(canonical_network("10.0.0.0/33").isEmpty(), "маска > 32");
    check(canonical_network("10.0.0.1").isEmpty(), "голый IP без маски не сеть");
    check(canonical_network("10.0.0.1", true) == "10.0.0.1/32", "голый IP как /32");

    // Домены
    check(canonical_domain("youtube.com") == "youtube.com", "домен");
    check(canonical_domain("*.GoogLeVideo.com") == "*.googlevideo.com", "маска и регистр");
    check(canonical_domain("https://youtu.be/watch") == "youtu.be", "URL обрезается до хоста");
    check(canonical_domain("https://user:pass@evil.example/").isEmpty(), "учётные данные в URL");
    check(canonical_domain("1.2.3.4").isEmpty(), "IP не домен");
    check(canonical_domain("localhost").isEmpty(), "без точки не домен");
    check(canonical_domain("bad_host.example").isEmpty(), "подчёркивание недопустимо");

    // Разбор блока правил
    const Rules rules = parse("10.0.0.0/8, 192.168.0.0/16\nbad-net\n# комментарий\n",
                              "youtube.com; *.googlevideo.com\nhttps://user:pass@x.example\n");
    check(rules.nets.size() == 2, "две корректные сети");
    check(rules.invalidNets.size() == 1, "одна некорректная сеть");
    check(rules.domains.size() == 2, "два корректных домена");
    check(rules.invalidDomains.size() == 1, "один некорректный домен");
    check(!rules.valid(), "набор с ошибками не считается корректным");
    check(parse("10.0.0.0/8", "youtube.com").valid(), "корректный набор");

    // Сопоставление имён
    check(matches_domain("*.example.com", "a.example.com"), "поддомен под маской");
    check(!matches_domain("*.example.com", "notexample.com"), "посторонний домен не совпадает");
    check(matches_domain("*.example.com", "example.com"), "маска покрывает apex");
    check(matches_domain("example.com", "example.com"), "точное совпадение");
    check(!matches_domain("example.com", "a.example.com"), "точное не покрывает поддомен");
    check(matches_domain("example.com", "EXAMPLE.com."), "регистр и точка в конце");

    // Режимы
    check(mode_from_int(0) == Mode::All, "режим all");
    check(mode_from_int(1) == Mode::Include, "режим include");
    check(mode_from_int(2) == Mode::Exclude, "режим exclude");
    check(mode_from_int(7) == Mode::All, "неизвестный режим не превращается в exclude");

    if (failures == 0) {
        qInfo().noquote() << "OK: все проверки правил пройдены";
        return 0;
    }
    qWarning().noquote() << "Провалено проверок:" << failures;
    return 1;
}
