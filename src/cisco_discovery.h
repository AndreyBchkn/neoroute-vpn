#pragma once

#include <QList>
#include <QString>

/* Чтение профилей Cisco Secure Client без секретов: только адрес шлюза и
 * название файла. Пароли, закрытые ключи и сертификаты не читаются и не
 * копируются — сертификат пользователь выбирает отдельно. */
namespace CiscoDiscovery
{
struct Profile
{
    QString name;
    QString gateway;
};

struct Result
{
    QList<Profile> profiles;
    bool supported = false;
    bool hadUnreadableProfiles = false;
    /* true только если программа работает в сеансе активного рабочего стола:
     * иначе HKCU принадлежит другой учётной записи и импорт писал бы не туда. */
    bool sameUserContext = false;
};

Result discover();
} // namespace CiscoDiscovery
