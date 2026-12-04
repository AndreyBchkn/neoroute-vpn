#include "dialog/splitrules.h"

#include <QStringList>
#include <cstdio>

namespace
{
int failures = 0;

void check(bool value, const char* what)
{
    if (!value) {
        ++failures;
        std::printf("FAIL: %s\n", what);
    }
}
}

/* Самопроверка семантики правил: запускается ключом --self-test.
 * Нужна, чтобы после правок маршрутизации можно было одной командой
 * убедиться, что разбор и сопоставление доменов не сломались. */
int run_selftest()
{
    using namespace SplitRules;

    check(canonical_network("10.0.0.0/8") == "10.0.0.0/8", "10.0.0.0/8");
    check(canonical_network("142.250.1.5/15") == "142.250.0.0/15", "выравнивание по маске");
    check(canonical_network("10.0.0.0/0").isEmpty(), "маршрут по умолчанию запрещён");
    check(canonical_network("300.1.1.1/24").isEmpty(), "октет > 255");
    check(canonical_network("10.0.0.0/33").isEmpty(), "маска > 32");
    check(canonical_network("10.0.0.1").isEmpty(), "голый IP без маски не сеть");
    check(canonical_network("10.0.0.1", true) == "10.0.0.1/32", "голый IP как /32");

    check(canonical_domain("youtube.com") == "youtube.com", "домен");
    check(canonical_domain("*.GoogLeVideo.com") == "*.googlevideo.com", "маска и регистр");
    check(canonical_domain("https://youtu.be/watch") == "youtu.be", "URL обрезается до хоста");
    check(canonical_domain("https://user:pass@evil.example/").isEmpty(), "учётные данные в URL");
    check(canonical_domain("1.2.3.4").isEmpty(), "IP не домен");
    check(canonical_domain("localhost").isEmpty(), "без точки не домен");
    check(canonical_domain("bad_host.example").isEmpty(), "подчёркивание недопустимо");

    const Rules rules = parse("10.0.0.0/8, 192.168.0.0/16\nbad-net\n# комментарий\n",
                              "youtube.com; *.googlevideo.com\nhttps://user:pass@x.example\n");
    check(rules.nets.size() == 2, "две корректные сети");
    check(rules.invalidNets.size() == 1, "одна некорректная сеть");
    check(rules.domains.size() == 2, "два корректных домена");
    check(rules.invalidDomains.size() == 1, "один некорректный домен");
    check(!rules.valid(), "набор с ошибками не считается корректным");
    check(parse("10.0.0.0/8", "youtube.com").valid(), "корректный набор");

    check(matches_domain("*.example.com", "a.example.com"), "поддомен под маской");
    check(matches_domain("*.example.com", "example.com"), "маска покрывает apex");
    check(!matches_domain("*.example.com", "notexample.com"), "посторонний домен не совпадает");
    check(matches_domain("example.com", "example.com"), "точное совпадение");
    check(!matches_domain("example.com", "a.example.com"), "точное не покрывает поддомен");
    check(matches_domain("example.com", "EXAMPLE.com."), "регистр и точка в конце");

    check(is_broad_cdn_domain("*.cloudfront.net"), "широкий CDN распознан");
    check(is_broad_cdn_domain("cloudfront.net"), "корень CDN распознан");
    check(!is_broad_cdn_domain("youtube.com"), "обычный домен не считается CDN");

    check(is_broad_network("104.16.0.0/12"), "/12 слишком широкая");
    check(is_broad_network("10.0.0.0/8"), "/8 слишком широкая");
    check(!is_broad_network("157.240.0.0/16"), "/16 допустима");
    check(!is_broad_network("31.13.72.36/32"), "/32 допустима");

    check(is_adult_domain("pornhub.com"), "порно-домен распознан");
    check(is_adult_domain("*.pornhub.com"), "маска порно-домена распознана");
    check(is_adult_domain("www.xvideos.com"), "поддомен порно-сайта распознан");
    check(is_adult_domain("hentai-stream.example"), "ключ внутри метки распознан");
    check(is_adult_domain("sex.example"), "точная метка sex распознана");
    check(is_adult_domain("example.xxx"), "взрослый TLD распознан");
    check(!is_adult_domain("youtube.com"), "обычный домен не считается порно");
    check(!is_adult_domain("sussex.ac.uk"), "sussex не задет меткой sex");

    {
        QStringList nets{"104.16.0.0/12", "157.240.0.0/16"};
        QStringList domains{"pornhub.com", "youtube.com"};
        const FilterStats st = filter_entries(nets, domains);
        check(nets.size() == 1 && nets.first() == "157.240.0.0/16", "фильтр оставил нормальную сеть");
        check(domains.size() == 1 && domains.first() == "youtube.com", "фильтр оставил нормальный домен");
        check(st.broadNets == 1 && st.adultDomains == 1, "фильтр посчитал отброшенное");
    }

    check(mode_from_int(0) == Mode::All, "режим all");
    check(mode_from_int(1) == Mode::Include, "режим include");
    check(mode_from_int(2) == Mode::Exclude, "режим exclude");
    check(mode_from_int(7) == Mode::All, "неизвестный режим не превращается в exclude");

    if (failures == 0) {
        std::printf("OK: все проверки правил пройдены\n");
        return 0;
    }
    std::printf("Провалено проверок: %d\n", failures);
    return 1;
}
