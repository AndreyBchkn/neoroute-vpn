#ifndef SPLITRULESDIALOG_H
#define SPLITRULESDIALOG_H

#include "splitrules.h"

#include <QDialog>
#include <QSet>
#include <QVector>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QPlainTextEdit;
class QTableWidget;
class QTabWidget;
class QThread;
class QTimer;
class QTreeWidget;

class SplitRulesDialog : public QDialog
{
    Q_OBJECT

public:
    SplitRulesDialog(int mode, const QString& nets, const QString& domains,
                     bool watchDns, const QString& listUrls, bool listsAuto,
                     QWidget* parent = nullptr);
    ~SplitRulesDialog() override;

    int get_mode() const;
    QString get_nets() const;
    QString get_domains() const;
    bool get_watch_dns() const;
    QString get_list_urls() const;
    bool get_lists_auto() const;

private:
    struct Resource {
        QString id;
        QString name;
        QString category;
        QString searchText;
        QStringList nets;
        QStringList domains;
        bool wholeSource = false;
        bool imported = false;
    };
    struct CacheResult;

    SplitRules::Mode selected_mode() const;
    void update_mode();
    void show_preview(const SplitRules::Rules& rules);
    void validate_and_accept();
    void add_source();
    void remove_source();
    void start_cache_work(bool download);
    void update_source_controls();
    void refresh_categories();
    void refresh_imported();
    void filter_resources();
    void render_page();
    void add_selected();
    void schedule_refresh(bool sourcesChanged = false);

    QTabWidget* tabs = nullptr;
    QWidget* previewPage = nullptr;
    QComboBox* modeCombo = nullptr;
    QPlainTextEdit* netsEdit = nullptr;
    QPlainTextEdit* domainsEdit = nullptr;
    QPlainTextEdit* previewView = nullptr;
    QLabel* modeHint = nullptr;
    QLabel* netsLabel = nullptr;
    QLabel* domainsLabel = nullptr;
    QCheckBox* watchBox = nullptr;
    QCheckBox* listsAutoBox = nullptr;
    QTreeWidget* sourcesTree = nullptr;
    QLabel* downloadStatus = nullptr;
    QPushButton* removeSourceButton = nullptr;
    QPushButton* downloadButton = nullptr;
    QPushButton* cancelDownloadButton = nullptr;
    QLineEdit* serviceSearch = nullptr;
    QComboBox* serviceCategory = nullptr;
    QLabel* catalogStatus = nullptr;
    QLabel* selectionStatus = nullptr;
    QLabel* pageStatus = nullptr;
    QTableWidget* serviceList = nullptr;
    QPushButton* addButton = nullptr;
    QPushButton* prevButton = nullptr;
    QPushButton* nextButton = nullptr;
    QTimer* filterDelay = nullptr;
    QTimer* refreshDelay = nullptr;
    QThread* worker = nullptr;
    bool downloading = false;
    bool sourceRefreshPending = false;
    bool ruleRefreshPending = false;
    QStringList loadedUrls;
    QVector<Resource> resources;
    QVector<qsizetype> filteredRows;
    QSet<QString> selectedIds;
    qsizetype serviceCount = 0;
    qsizetype page = 0;
};

#endif // SPLITRULESDIALOG_H
