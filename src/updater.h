#pragma once

#include <QObject>
#include <QString>
#include <QUrl>

class QNetworkAccessManager;
class QNetworkReply;

/* Проверка обновлений по GitHub Releases проекта NeoRoute VPN.
 *
 * Публичный репозиторий, поэтому авторизация не нужна — достаточно
 * GitHub API (60 запросов в час с адреса, нам хватает с запасом).
 *
 * У платформ свои линейки версий: Windows публикуется тегом v2.x.y,
 * macOS — v1.x.y-macos. Поэтому обновление ищется не по «последнему
 * релизу», а по первому подходящему для текущей платформы. */
class Updater : public QObject
{
    Q_OBJECT
public:
    explicit Updater(QObject* parent = nullptr);

    /* Запрос к API. Результат придёт сигналом checked(). Повторный вызов
     * во время работы игнорируется. */
    void check();

    bool isBusy() const { return m_reply != nullptr; }

signals:
    /* version — версия с GitHub (без ведущей v), url — страница релиза,
     * fileUrl — прямая ссылка на файл для своей платформы (может быть пустой). */
    void checked(bool updateAvailable, const QString& version,
                 const QUrl& pageUrl, const QUrl& fileUrl, const QString& error);

private:
    void onFinished();

    QNetworkAccessManager* m_net = nullptr;
    QNetworkReply* m_reply = nullptr;
};

/* Сравнение версий вида "2.1.0" и "2.1.10": -1, 0, 1. */
int compareVersions(const QString& a, const QString& b);
