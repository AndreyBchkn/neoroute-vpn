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

    /* Скачать файл обновления и запустить установку без участия пользователя:
     * программа закроется сама, установщик поставит новую версию и запустит
     * её снова. Система может запросить права администратора — это единственное
     * действие, которое остаётся человеку. */
    void installUpdate(const QUrl& fileUrl);

    bool isBusy() const { return m_reply != nullptr; }

signals:
    void downloadProgress(qint64 received, qint64 total);
    /* Установка запущена: приложение должно закрыться. */
    void installStarted();
    void installFailed(const QString& error);
    /* version — версия с GitHub (без ведущей v), url — страница релиза,
     * fileUrl — прямая ссылка на файл для своей платформы (может быть пустой). */
    void checked(bool updateAvailable, const QString& version,
                 const QUrl& pageUrl, const QUrl& fileUrl, const QString& error);

private:
    void onFinished();
    void onDownloadFinished();
    bool writeInstallScript(const QString& installerPath, QString* scriptPath, QString* error);

    QNetworkAccessManager* m_net = nullptr;
    QNetworkReply* m_reply = nullptr;
    QNetworkReply* m_download = nullptr;
    QUrl m_installerUrl;
};

/* Сравнение версий вида "2.1.0" и "2.1.10": -1, 0, 1. */
int compareVersions(const QString& a, const QString& b);
