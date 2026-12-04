#include "splitrulesdialog.h"
#include "../translate.h"

#include "list_sources.h"
#include "services_catalog.h"
#include "splitlists.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHash>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTabWidget>
#include <QThread>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <memory>

namespace
{
constexpr qsizetype pageSize = 100;
constexpr int urlRole = Qt::UserRole;
constexpr int sourceNameRole = Qt::UserRole + 1;
constexpr int customSourceRole = Qt::UserRole + 2;

QLabel* wrapped_label(const QString& text, QWidget* parent)
{
    auto* label = new QLabel(text, parent);
    label->setWordWrap(true);
    label->setTextFormat(Qt::PlainText);
    return label;
}
}

struct SplitRulesDialog::CacheResult {
    QVector<Resource> rows;
    QHash<QString, QString> sourceStatus;
    QStringList report;
    bool canceled = false;
};

SplitRulesDialog::SplitRulesDialog(int mode, const QString& nets, const QString& domains,
                                   bool watchDns, const QString& listUrls, bool listsAuto, QWidget* parent)
    : QDialog(parent)
{
    setWindowTitle(T("Правила туннеля"));
    resize(900, 650);
    auto* outer = new QVBoxLayout(this);
    tabs = new QTabWidget(this);
    outer->addWidget(tabs, 1);

    auto* mainPage = new QWidget(tabs);
    auto* rulesLayout = new QVBoxLayout(mainPage);
    auto* form = new QFormLayout;
    modeCombo = new QComboBox(mainPage);
    modeCombo->addItem(T("Весь трафик через VPN"), int(SplitRules::Mode::All));
    modeCombo->addItem(T("Только выбранные сети и сайты через VPN"), int(SplitRules::Mode::Include));
    modeCombo->addItem(T("Всё через VPN, кроме указанных"), int(SplitRules::Mode::Exclude));
    modeCombo->setCurrentIndex(modeCombo->findData(int(SplitRules::mode_from_int(mode))));
    form->addRow(T("&Режим:"), modeCombo);
    rulesLayout->addLayout(form);
    modeHint = wrapped_label({}, mainPage);
    rulesLayout->addWidget(modeHint);

    auto* columns = new QHBoxLayout;
    columns->setSpacing(12);
    auto* netColumn = new QVBoxLayout;
    netsLabel = new QLabel(mainPage);
    netsEdit = new QPlainTextEdit(nets, mainPage);
    netsEdit->setPlaceholderText(T("Одна IPv4-сеть в строке, например 142.250.0.0/15"));
    netsEdit->setAccessibleName(T("Правила для IPv4-сетей"));
    netsLabel->setBuddy(netsEdit);
    netColumn->addWidget(netsLabel);
    netColumn->addWidget(netsEdit, 1);
    columns->addLayout(netColumn, 1);

    auto* domainColumn = new QVBoxLayout;
    domainsLabel = new QLabel(mainPage);
    domainsEdit = new QPlainTextEdit(domains, mainPage);
    domainsEdit->setPlaceholderText(T("Один домен в строке, например example.com или *.example.com"));
    domainsEdit->setAccessibleName(T("Правила для доменов"));
    domainsLabel->setBuddy(domainsEdit);
    domainColumn->addWidget(domainsLabel);
    domainColumn->addWidget(domainsEdit, 1);
    columns->addLayout(domainColumn, 1);
    rulesLayout->addLayout(columns, 1);
    rulesLayout->addWidget(wrapped_label(T("Правило *.example.com охватывает только поддомены. Для самого example.com нужна отдельная строка."), mainPage));
    watchBox = new QCheckBox(T("Следить за DNS-кэшем"), mainPage);
    watchBox->setToolTip(T("Добавлять маршруты для доменов по мере их появления в системном DNS-кэше."));
    watchBox->setChecked(watchDns);
    rulesLayout->addWidget(watchBox);
    tabs->addTab(mainPage, T("Правила"));

    auto* catalogPage = new QWidget(tabs);
    auto* catalogLayout = new QVBoxLayout(catalogPage);
    catalogLayout->addWidget(wrapped_label(T("Выберите ресурсы и добавьте их в профиль. Правила из каталогов копируются в профиль и не изменяются при обновлении источников."), catalogPage));
    auto* filters = new QHBoxLayout;
    serviceSearch = new QLineEdit(catalogPage);
    serviceSearch->setAccessibleName(T("Поиск по каталогу"));
    serviceSearch->setPlaceholderText(T("Поиск по названию, домену или категории"));
    serviceSearch->setClearButtonEnabled(true);
    serviceCategory = new QComboBox(catalogPage);
    serviceCategory->setAccessibleName(T("Категория каталога"));
    filters->addWidget(serviceSearch, 1);
    filters->addWidget(serviceCategory);
    catalogLayout->addLayout(filters);
    catalogStatus = wrapped_label(T("Чтение локальных списков…"), catalogPage);
    catalogLayout->addWidget(catalogStatus);
    serviceList = new QTableWidget(0, 3, catalogPage);
    serviceList->setObjectName(QStringLiteral("serviceCatalog"));
    serviceList->setAccessibleName(T("Ресурсы каталога, пробел отмечает выбранную строку"));
    serviceList->setHorizontalHeaderLabels({T("Ресурс"), T("Категория"), T("Правила")});
    serviceList->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    serviceList->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    serviceList->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    serviceList->verticalHeader()->hide();
    serviceList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    serviceList->setSelectionBehavior(QAbstractItemView::SelectRows);
    serviceList->setAlternatingRowColors(true);
    serviceList->setWordWrap(false);
    catalogLayout->addWidget(serviceList, 1);
    auto* pagination = new QHBoxLayout;
    prevButton = new QPushButton(T("Назад"), catalogPage);
    nextButton = new QPushButton(T("Далее"), catalogPage);
    prevButton->setAutoDefault(false);
    nextButton->setAutoDefault(false);
    pageStatus = wrapped_label({}, catalogPage);
    pagination->addWidget(prevButton);
    pagination->addWidget(nextButton);
    pagination->addWidget(pageStatus, 1);
    catalogLayout->addLayout(pagination);
    auto* addRow = new QHBoxLayout;
    selectionStatus = wrapped_label({}, catalogPage);
    addButton = new QPushButton(T("Добавить отмеченные"), catalogPage);
    addButton->setAutoDefault(false);
    addRow->addWidget(selectionStatus, 1);
    addRow->addWidget(addButton);
    catalogLayout->addLayout(addRow);
    tabs->addTab(catalogPage, T("Каталог сервисов"));

    auto* listsPage = new QWidget(tabs);
    auto* listsLayout = new QVBoxLayout(listsPage);
    listsLayout->addWidget(wrapped_label(T("Отметьте источники. Встроенные списки доступны сразу; внешние нужно сначала загрузить. Затем выберите нужные ресурсы в каталоге и добавьте в правила."), listsPage));
    sourcesTree = new QTreeWidget(listsPage);
    sourcesTree->setAccessibleName(T("Источники готовых списков"));
    sourcesTree->setHeaderLabels({T("Источник"), T("Локальные данные")});
    sourcesTree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    sourcesTree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    sourcesTree->setUniformRowHeights(true);
    sourcesTree->setAlternatingRowColors(true);
    QHash<QString, ListSources::State> stored;
    const auto parsedState = ListSources::parse_state(listUrls);
    for (const auto& entry : parsedState) {
        stored.insert(entry.url, entry);
    }
    QHash<QString, QTreeWidgetItem*> groups;
    QSet<QString> known;
    const auto addSourceItem = [this, &groups, &known](const QString& category, const QString& name,
                                                     const QString& url, bool checked, bool custom) {
        if (known.contains(url)) {
            return;
        }
        known.insert(url);
        auto* group = groups.value(category);
        if (!group) {
            group = new QTreeWidgetItem(sourcesTree, {category});
            group->setFirstColumnSpanned(true);
            group->setFlags(Qt::ItemIsEnabled);
            groups.insert(category, group);
        }
        auto* item = new QTreeWidgetItem(group, {name});
        item->setData(0, urlRole, url);
        item->setData(0, sourceNameRole, name);
        item->setData(0, customSourceRole, custom);
        item->setToolTip(0, url);
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
        item->setCheckState(0, checked ? Qt::Checked : Qt::Unchecked);
    };
    for (const auto& source : ListSources::catalog()) {
        addSourceItem(source.group, source.name, source.url,
                      stored.value(source.url, {source.url, source.default_enabled}).enabled, false);
    }
    for (const auto& entry : parsedState) {
        addSourceItem(T("Свои ссылки"), entry.url, entry.url, entry.enabled, true);
    }
    sourcesTree->expandAll();
    listsLayout->addWidget(sourcesTree, 1);
    auto* sourceButtons = new QHBoxLayout;
    auto* addSourceButton = new QPushButton(T("Добавить ссылку…"), listsPage);
    removeSourceButton = new QPushButton(T("Удалить свою ссылку"), listsPage);
    addSourceButton->setAutoDefault(false);
    removeSourceButton->setAutoDefault(false);
    sourceButtons->addWidget(addSourceButton);
    sourceButtons->addWidget(removeSourceButton);
    sourceButtons->addStretch(1);
    listsLayout->addLayout(sourceButtons);
    auto* downloadRow = new QHBoxLayout;
    listsAutoBox = new QCheckBox(T("Обновлять локальный кэш при подключении"), listsPage);
    listsAutoBox->setChecked(listsAuto);
    downloadButton = new QPushButton(T("Загрузить отмеченные"), listsPage);
    cancelDownloadButton = new QPushButton(T("Отменить загрузку"), listsPage);
    downloadButton->setAutoDefault(false);
    cancelDownloadButton->setAutoDefault(false);
    cancelDownloadButton->hide();
    downloadRow->addWidget(listsAutoBox, 1);
    downloadRow->addWidget(downloadButton);
    downloadRow->addWidget(cancelDownloadButton);
    listsLayout->addLayout(downloadRow);
    downloadStatus = wrapped_label({}, listsPage);
    downloadStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    listsLayout->addWidget(downloadStatus);
    tabs->addTab(listsPage, T("Готовые списки"));

    previewPage = new QWidget(tabs);
    auto* previewLayout = new QVBoxLayout(previewPage);
    previewLayout->addWidget(wrapped_label(T("Проверка показывает правила, которые будут сохранены в профиль. Она не проверяет доступность серверов или работу VPN."), previewPage));
    previewView = new QPlainTextEdit(previewPage);
    previewView->setReadOnly(true);
    previewView->setAccessibleName(T("Результат проверки правил"));
    previewLayout->addWidget(previewView, 1);
    tabs->addTab(previewPage, T("Проверка"));

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
    buttons->button(QDialogButtonBox::Save)->setText(T("Применить к профилю"));
    buttons->button(QDialogButtonBox::Cancel)->setText(T("Отмена"));
    outer->addWidget(buttons);
    outer->addWidget(wrapped_label(T("Изменения вступят в силу после сохранения профиля и следующего подключения."), this));

    filterDelay = new QTimer(this);
    filterDelay->setSingleShot(true);
    filterDelay->setInterval(160);
    refreshDelay = new QTimer(this);
    refreshDelay->setSingleShot(true);
    refreshDelay->setInterval(180);
    connect(filterDelay, &QTimer::timeout, this, &SplitRulesDialog::filter_resources);
    connect(refreshDelay, &QTimer::timeout, this, [this] {
        if (ruleRefreshPending) {
            ruleRefreshPending = false;
            const auto rules = SplitRules::parse(netsEdit->toPlainText(), domainsEdit->toPlainText());
            refresh_imported();
            if (tabs->currentWidget() == previewPage) {
                show_preview(rules);
            }
        }
        if (sourceRefreshPending && !worker) {
            sourceRefreshPending = false;
            if (ListSources::enabled_urls(get_list_urls()) != loadedUrls) {
                start_cache_work(false);
            }
        }
    });
    connect(buttons, &QDialogButtonBox::accepted, this, &SplitRulesDialog::validate_and_accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(modeCombo, &QComboBox::currentIndexChanged, this, &SplitRulesDialog::update_mode);
    connect(tabs, &QTabWidget::currentChanged, this, [this] {
        if (tabs->currentWidget() == previewPage) {
            show_preview(SplitRules::parse(netsEdit->toPlainText(), domainsEdit->toPlainText()));
        }
    });
    connect(netsEdit, &QPlainTextEdit::textChanged, this, [this] { schedule_refresh(); });
    connect(domainsEdit, &QPlainTextEdit::textChanged, this, [this] { schedule_refresh(); });
    connect(watchBox, &QCheckBox::toggled, this, [this] { schedule_refresh(); });
    connect(serviceSearch, &QLineEdit::textChanged, this, [this] { filterDelay->start(); });
    connect(serviceCategory, &QComboBox::currentIndexChanged, this, &SplitRulesDialog::filter_resources);
    connect(addButton, &QPushButton::clicked, this, &SplitRulesDialog::add_selected);
    connect(prevButton, &QPushButton::clicked, this, [this] { --page; render_page(); });
    connect(nextButton, &QPushButton::clicked, this, [this] { ++page; render_page(); });
    connect(serviceList, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
        if (item->column() != 0) {
            return;
        }
        const QString id = item->data(Qt::UserRole).toString();
        if (item->checkState() == Qt::Checked) {
            selectedIds.insert(id);
        } else {
            selectedIds.remove(id);
        }
        selectionStatus->setText(T("Отмечено для добавления: %1").arg(selectedIds.size()));
        addButton->setEnabled(!selectedIds.isEmpty());
    });
    connect(addSourceButton, &QPushButton::clicked, this, &SplitRulesDialog::add_source);
    connect(removeSourceButton, &QPushButton::clicked, this, &SplitRulesDialog::remove_source);
    connect(sourcesTree, &QTreeWidget::itemSelectionChanged, this, &SplitRulesDialog::update_source_controls);
    connect(sourcesTree, &QTreeWidget::itemChanged, this, [this] { schedule_refresh(true); });
    connect(downloadButton, &QPushButton::clicked, this, [this] { start_cache_work(true); });
    connect(cancelDownloadButton, &QPushButton::clicked, this, [this] {
        if (worker) {
            worker->requestInterruption();
            cancelDownloadButton->setEnabled(false);
            downloadStatus->setText(T("Отмена загрузки…"));
        }
    });

    for (int i = 0; i < ServicesCatalog::count(); ++i) {
        const auto& item = ServicesCatalog::all()[i];
        Resource row;
        row.id = QString::fromUtf8(item.id);
        row.name = QString::fromUtf8(item.name);
        row.category = QString::fromUtf8(item.category);
        row.domains = ServicesCatalog::domains_for({row.id});
        row.nets = ServicesCatalog::cidrs_for({row.id});
        row.searchText = (row.name + QLatin1Char(' ') + row.category + QLatin1Char(' ') + row.domains.join(QLatin1Char(' '))).toCaseFolded();
        resources << std::move(row);
    }
    serviceCount = resources.size();
    update_mode();
    refresh_imported();
    refresh_categories();
    filter_resources();
    update_source_controls();
    start_cache_work(false);
}

SplitRulesDialog::~SplitRulesDialog()
{
    if (worker) {
        worker->requestInterruption();
        worker->wait();
        delete worker;
    }
}

SplitRules::Mode SplitRulesDialog::selected_mode() const
{
    return SplitRules::mode_from_int(modeCombo->currentData().toInt());
}

int SplitRulesDialog::get_mode() const { return int(selected_mode()); }
QString SplitRulesDialog::get_nets() const { return netsEdit->toPlainText(); }
QString SplitRulesDialog::get_domains() const { return domainsEdit->toPlainText(); }
bool SplitRulesDialog::get_watch_dns() const { return watchBox->isChecked(); }
bool SplitRulesDialog::get_lists_auto() const { return listsAutoBox->isChecked(); }

QString SplitRulesDialog::get_list_urls() const
{
    QVector<ListSources::State> state;
    for (QTreeWidgetItemIterator it(sourcesTree); *it; ++it) {
        const QString url = (*it)->data(0, urlRole).toString();
        if (!url.isEmpty()) {
            state.append({url, (*it)->checkState(0) == Qt::Checked});
        }
    }
    return ListSources::serialize_state(state);
}

void SplitRulesDialog::update_mode()
{
    switch (selected_mode()) {
    case SplitRules::Mode::All:
        modeHint->setText(T("Весь трафик идёт через VPN. Правила сохраняются, но в этом режиме не применяются."));
        netsLabel->setText(T("&Сети (неактивные)"));
        domainsLabel->setText(T("&Домены (неактивные)"));
        break;
    case SplitRules::Mode::Include:
        modeHint->setText(T("Через VPN идут только перечисленные сети и сайты. Остальной трафик идёт напрямую."));
        netsLabel->setText(T("&Сети через VPN"));
        domainsLabel->setText(T("&Домены через VPN"));
        break;
    case SplitRules::Mode::Exclude:
        modeHint->setText(T("Перечисленные сети и сайты идут напрямую. Остальной трафик идёт через VPN."));
        netsLabel->setText(T("&Сети напрямую"));
        domainsLabel->setText(T("&Домены напрямую"));
        break;
    }
    watchBox->setEnabled(selected_mode() != SplitRules::Mode::All);
    schedule_refresh();
}

void SplitRulesDialog::show_preview(const SplitRules::Rules& rules)
{
    QStringList report{modeHint->text()};
    report << T("IPv4-сетей: %1 · Доменов: %2").arg(rules.nets.size()).arg(rules.domains.size());
    if (selected_mode() == SplitRules::Mode::Include && rules.empty()) {
        report << T("Внимание: ни одной сети или сайта не выбрано.");
    } else if (selected_mode() == SplitRules::Mode::Exclude && rules.empty()) {
        report << T("Исключений нет: трафик не будет обходить VPN по этим правилам.");
    }
    if (!rules.valid()) {
        report << QString();
        for (const QString& net : rules.invalidNets.mid(0, 25)) {
            report << T("Некорректная IPv4-сеть: %1").arg(net);
        }
        for (const QString& domain : rules.invalidDomains.mid(0, 25)) {
            report << T("Некорректный домен: %1").arg(domain);
        }
        report << T("Ошибок: %1. Используйте IPv4-префиксы /1–/32; для всего трафика выберите соответствующий режим.")
                      .arg(rules.invalidNets.size() + rules.invalidDomains.size());
    }
    if (!rules.nets.isEmpty()) {
        report << QString() << T("Сети:") << rules.nets.mid(0, 50);
        if (rules.nets.size() > 50) {
            report << T("… и ещё %1").arg(rules.nets.size() - 50);
        }
    }
    QStringList broadCdn;
    for (const QString& domain : rules.domains) {
        if (SplitRules::is_broad_cdn_domain(domain)) broadCdn << domain;
    }
    if (!broadCdn.isEmpty()) {
        report << QString()
               << T("Внимание: %1 — это сети доставки контента (CDN). Одно такое правило "
                     "направляет в туннель тысячи чужих сайтов и служебный трафик, "
                     "который делит с ними адреса. По возможности укажите конкретные сервисы.")
                      .arg(broadCdn.mid(0, 6).join(QStringLiteral(", ")))
               << QString();
    }
    if (!rules.domains.isEmpty()) {
        report << QString() << T("Домены:") << rules.domains.mid(0, 50);
        if (rules.domains.size() > 50) {
            report << T("… и ещё %1").arg(rules.domains.size() - 50);
        }
    }
    previewView->setPlainText(report.join(QLatin1Char('\n')));
}

void SplitRulesDialog::validate_and_accept()
{
    const auto rules = SplitRules::parse(get_nets(), get_domains());
    show_preview(rules);
    if (!rules.valid()) {
        tabs->setCurrentWidget(previewPage);
        previewView->setFocus();
        return;
    }
    if (selected_mode() == SplitRules::Mode::Include && rules.empty()) {
        tabs->setCurrentWidget(previewPage);
        if (QMessageBox::question(this, T("Пустые правила"),
              T("Ни одного правила не задано. Сохранить режим «только выбранные» без правил?"),
              QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
            return;
        }
    }
    const QSignalBlocker netSignals(netsEdit);
    const QSignalBlocker domainSignals(domainsEdit);
    netsEdit->setPlainText(rules.nets.join(QLatin1Char('\n')));
    domainsEdit->setPlainText(rules.domains.join(QLatin1Char('\n')));
    accept();
}

void SplitRulesDialog::add_source()
{
    bool ok = false;
    const QString text = QInputDialog::getText(this, T("Свой источник"), T("HTTP(S)-адрес списка (.lst или .txt):"),
                                               QLineEdit::Normal, QString(), &ok);
    if (!ok) {
        return;
    }
    const QString url = ListSources::canonical_download_url(text);
    if (url.isEmpty()) {
        QMessageBox::warning(this, T("Некорректная ссылка"), T("Укажите полный HTTP(S)-адрес без логина и пароля."));
        return;
    }
    for (QTreeWidgetItemIterator it(sourcesTree); *it; ++it) {
        if ((*it)->data(0, urlRole).toString() == url) {
            (*it)->setCheckState(0, Qt::Checked);
            sourcesTree->setCurrentItem(*it);
            sourcesTree->scrollToItem(*it);
            downloadStatus->setText(T("Этот источник уже есть в списке."));
            return;
        }
    }
    QTreeWidgetItem* group = nullptr;
    for (int i = 0; i < sourcesTree->topLevelItemCount(); ++i) {
        if (sourcesTree->topLevelItem(i)->text(0) == T("Свои ссылки")) {
            group = sourcesTree->topLevelItem(i);
            break;
        }
    }
    if (!group) {
        group = new QTreeWidgetItem(sourcesTree, {T("Свои ссылки")});
        group->setFirstColumnSpanned(true);
        group->setFlags(Qt::ItemIsEnabled);
    }
    auto* item = new QTreeWidgetItem(group, {url, T("Не загружен")});
    item->setData(0, urlRole, url);
    item->setData(0, sourceNameRole, url);
    item->setData(0, customSourceRole, true);
    item->setToolTip(0, url);
    item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
    item->setCheckState(0, Qt::Checked);
    group->setExpanded(true);
    sourcesTree->setCurrentItem(item);
    sourcesTree->scrollToItem(item);
    schedule_refresh(true);
}

void SplitRulesDialog::remove_source()
{
    auto* item = sourcesTree->currentItem();
    if (!item || !item->data(0, customSourceRole).toBool()) {
        return;
    }
    auto* group = item->parent();
    delete item;
    if (group && group->childCount() == 0) {
        delete group;
    }
    schedule_refresh(true);
}

void SplitRulesDialog::update_source_controls()
{
    const auto* item = sourcesTree->currentItem();
    removeSourceButton->setEnabled(item && item->data(0, customSourceRole).toBool());
    downloadButton->setEnabled(!worker && !ListSources::enabled_download_urls(get_list_urls()).isEmpty());
    cancelDownloadButton->setVisible(downloading);
}

void SplitRulesDialog::schedule_refresh(bool sourcesChanged)
{
    sourceRefreshPending = sourceRefreshPending || sourcesChanged;
    ruleRefreshPending = ruleRefreshPending || !sourcesChanged;
    if (sourcesChanged) {
        update_source_controls();
    }
    refreshDelay->start();
}

void SplitRulesDialog::start_cache_work(bool download)
{
    if (worker) {
        return;
    }
    const QStringList urls = ListSources::enabled_urls(get_list_urls());
    const QStringList remoteUrls = ListSources::enabled_download_urls(get_list_urls());
    if (download && remoteUrls.isEmpty()) {
        return;
    }
    QStringList disabledUrls;
    QHash<QString, QString> names;
    QHash<QString, QStringList> builtins;
    for (QTreeWidgetItemIterator it(sourcesTree); *it; ++it) {
        const QString url = (*it)->data(0, urlRole).toString();
        if (url.isEmpty()) {
            continue;
        }
        names.insert(url, (*it)->data(0, sourceNameRole).toString());
        if (!urls.contains(url)) {
            disabledUrls << url;
        } else if (url.startsWith(QStringLiteral("builtin:"))) {
            builtins.insert(url, ListSources::builtin_domains(url));
        }
    }
    const auto result = std::make_shared<CacheResult>();
    worker = QThread::create([result, urls, remoteUrls, disabledUrls, names, builtins, download] {
        const auto canceled = [] { return QThread::currentThread()->isInterruptionRequested(); };
        if (download) {
            for (const QString& url : remoteUrls) {
                if (canceled()) {
                    result->canceled = true;
                    break;
                }
                QString error;
                const int count = SplitLists::download(url, &error, canceled);
                result->report << (count >= 0 ? T("%1: %2 записей").arg(names.value(url)).arg(count)
                                              : T("%1: %2 (старый кэш сохранён)").arg(names.value(url), error));
            }
        }
        const QString category = T("Из списков");
        for (const QString& url : urls) {
            if (canceled()) {
                result->canceled = true;
                return;
            }
            const bool builtin = builtins.contains(url);
            bool readable = builtin;
            const QStringList entries = builtin ? builtins.value(url) : SplitLists::load_cached(url, &readable);
            if (!readable) {
                result->sourceStatus.insert(url, T("Нет доступного кэша"));
                continue;
            }
            const QString sourceName = names.value(url, url);
            QHash<QString, Resource> grouped;
            Resource whole;
            whole.id = QStringLiteral("whole|") + url;
            whole.name = T("%1 — весь список").arg(sourceName);
            whole.category = category;
            whole.wholeSource = true;
            QSet<QString> unique;
            for (const QString& entry : entries) {
                if (canceled()) {
                    result->canceled = true;
                    return;
                }
                const QString net = SplitRules::canonical_network(entry, true);
                const QString domain = net.isEmpty() ? SplitRules::canonical_domain(entry) : QString();
                const QString rule = net.isEmpty() ? domain : net;
                if (rule.isEmpty() || unique.contains(rule)) {
                    continue;
                }
                unique.insert(rule);
                const QString group = net.isEmpty() ? SplitLists::group_for_domain(domain) : net;
                auto& row = grouped[group];
                if (row.id.isEmpty()) {
                    row.id = QStringLiteral("entry|") + url + QLatin1Char('|') + group;
                    row.name = group;
                    row.category = category;
                    row.searchText = (group + QLatin1Char(' ') + sourceName).toCaseFolded();
                }
                if (net.isEmpty()) {
                    row.domains << domain;
                    whole.domains << domain;
                } else {
                    row.nets << net;
                    whole.nets << net;
                }
            }
            result->sourceStatus.insert(url, builtin ? T("Встроенный · %1").arg(unique.size())
                                                     : T("В кэше: %1").arg(unique.size()));
            if (unique.isEmpty()) {
                continue;
            }
            whole.searchText = whole.name.toCaseFolded();
            result->rows << std::move(whole);
            QVector<Resource> ordered;
            ordered.reserve(grouped.size());
            for (auto it = grouped.begin(); it != grouped.end(); ++it) {
                ordered << std::move(it.value());
            }
            std::sort(ordered.begin(), ordered.end(), [](const Resource& a, const Resource& b) { return a.name < b.name; });
            result->rows << std::move(ordered);
        }
        for (const QString& url : disabledUrls) {
            result->sourceStatus.insert(url, T("Не отмечен"));
        }
    });
    worker->setParent(this);
    downloading = download;
    downloadStatus->setText(download ? T("Загрузка источников…") : T("Чтение локальных списков…"));
    catalogStatus->setText(T("Обновление ресурсов из списков…"));
    cancelDownloadButton->setEnabled(download);
    update_source_controls();
    connect(worker, &QThread::finished, this, [this, result, urls, download] {
        worker->deleteLater();
        worker = nullptr;
        downloading = false;
        update_source_controls();
        if (result->canceled) {
            downloadStatus->setText(T("Загрузка отменена; уже загруженные источники остались в кэше."));
            catalogStatus->setText(T("Загрузка отменена."));
            if (download) {
                loadedUrls.clear();
                QTimer::singleShot(0, this, [this] { start_cache_work(false); });
            }
            return;
        }
        loadedUrls = urls;
        {
            const QSignalBlocker blocker(sourcesTree);
            for (QTreeWidgetItemIterator it(sourcesTree); *it; ++it) {
                const QString url = (*it)->data(0, urlRole).toString();
                if (!url.isEmpty()) {
                    (*it)->setText(1, result->sourceStatus.value(url));
                }
            }
        }
        resources.resize(serviceCount);
        resources << std::move(result->rows);
        QSet<QString> currentIds;
        if (!selectedIds.isEmpty()) {
            for (const Resource& row : resources) {
                if (selectedIds.contains(row.id)) {
                    currentIds.insert(row.id);
                }
            }
            selectedIds = std::move(currentIds);
        }
        catalogStatus->setText(T("Сервисов: %1 · Ресурсов из списков: %2")
                                   .arg(serviceCount).arg(resources.size() - serviceCount));
        if (download) {
            downloadStatus->setText(result->report.join(QLatin1Char('\n')));
        } else if (downloadStatus->text() == T("Чтение локальных списков…")) {
            downloadStatus->setText(T("Отмеченные источники доступны в каталоге при наличии данных."));
        }
        refresh_imported();
        refresh_categories();
        filter_resources();
        if (sourceRefreshPending) {
            refreshDelay->start();
        }
    });
    worker->start();
}

void SplitRulesDialog::refresh_categories()
{
    const QSignalBlocker blocker(serviceCategory);
    const QString previous = serviceCategory->currentData().toString();
    QSet<QString> categories;
    for (const Resource& row : resources) {
        categories.insert(row.category);
    }
    auto sorted = categories.values();
    sorted.sort(Qt::CaseInsensitive);
    serviceCategory->clear();
    serviceCategory->addItem(T("Все категории"), QString());
    for (const QString& category : sorted) {
        serviceCategory->addItem(category, category);
    }
    serviceCategory->setCurrentIndex(qMax(0, serviceCategory->findData(previous)));
}

void SplitRulesDialog::refresh_imported()
{
    const auto active = SplitRules::parse(get_nets(), get_domains());
    const QSet<QString> nets(active.nets.cbegin(), active.nets.cend());
    const QSet<QString> domains(active.domains.cbegin(), active.domains.cend());
    for (Resource& row : resources) {
        row.imported = (!row.nets.isEmpty() || !row.domains.isEmpty())
            && std::all_of(row.nets.cbegin(), row.nets.cend(), [&nets](const QString& net) { return nets.contains(net); })
            && std::all_of(row.domains.cbegin(), row.domains.cend(), [&domains](const QString& domain) { return domains.contains(domain); });
        if (row.imported) {
            selectedIds.remove(row.id);
        }
    }
    render_page();
}

void SplitRulesDialog::filter_resources()
{
    const QString needle = serviceSearch->text().trimmed().toCaseFolded();
    const QString category = serviceCategory->currentData().toString();
    filteredRows.clear();
    for (qsizetype i = 0; i < resources.size(); ++i) {
        const auto& row = resources.at(i);
        if ((category.isEmpty() || category == row.category)
            && (needle.isEmpty() || row.searchText.contains(needle) || row.category.toCaseFolded().contains(needle))) {
            filteredRows << i;
        }
    }
    page = 0;
    render_page();
}

void SplitRulesDialog::render_page()
{
    const QSignalBlocker blocker(serviceList);
    const qsizetype pageCount = (filteredRows.size() + pageSize - 1) / pageSize;
    page = qBound(qsizetype(0), page, qMax(qsizetype(0), pageCount - 1));
    const qsizetype first = page * pageSize;
    const qsizetype count = qMin(pageSize, filteredRows.size() - first);
    serviceList->setUpdatesEnabled(false);
    serviceList->clearContents();
    serviceList->setRowCount(int(count));
    for (qsizetype rowIndex = 0; rowIndex < count; ++rowIndex) {
        const qsizetype original = filteredRows.at(first + rowIndex);
        if (original >= resources.size()) {
            continue;
        }
        const Resource& row = resources.at(original);
        auto* name = new QTableWidgetItem(row.name);
        name->setData(Qt::UserRole, row.id);
        name->setToolTip(row.name);
        name->setFlags(Qt::ItemIsSelectable | (row.imported ? Qt::NoItemFlags : Qt::ItemIsEnabled | Qt::ItemIsUserCheckable));
        name->setCheckState(row.imported || selectedIds.contains(row.id) ? Qt::Checked : Qt::Unchecked);
        serviceList->setItem(int(rowIndex), 0, name);
        auto* category = new QTableWidgetItem(row.category);
        category->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
        serviceList->setItem(int(rowIndex), 1, category);
        auto* counts = new QTableWidgetItem(row.imported ? T("Уже в правилах")
                                : T("Сети: %1 · Домены: %2").arg(row.nets.size()).arg(row.domains.size()));
        counts->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
        serviceList->setItem(int(rowIndex), 2, counts);
    }
    serviceList->setUpdatesEnabled(true);
    prevButton->setEnabled(page > 0);
    nextButton->setEnabled(page + 1 < pageCount);
    pageStatus->setText(count == 0 ? T("Ничего не найдено")
                                  : T("%1–%2 из %3").arg(first + 1).arg(first + count).arg(filteredRows.size()));
    selectionStatus->setText(T("Отмечено для добавления: %1").arg(selectedIds.size()));
    addButton->setEnabled(!selectedIds.isEmpty());
}

void SplitRulesDialog::add_selected()
{
    qsizetype wholeSources = 0;
    for (const Resource& row : resources) {
        if (row.wholeSource && selectedIds.contains(row.id)) {
            ++wholeSources;
        }
    }
    if (wholeSources > 0 && QMessageBox::question(this, T("Импорт целого списка"),
          T("Выбрано целых списков: %1. Их правила будут скопированы в профиль. Продолжить?").arg(wholeSources),
          QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
        return;
    }
    const auto active = SplitRules::parse(get_nets(), get_domains());
    QSet<QString> nets(active.nets.cbegin(), active.nets.cend());
    QSet<QString> domains(active.domains.cbegin(), active.domains.cend());
    QStringList newNets, newDomains;
    const auto append = [](const QStringList& entries, QSet<QString>& known, QStringList& out) {
        for (const QString& entry : entries) {
            if (!known.contains(entry)) {
                known.insert(entry);
                out << entry;
            }
        }
    };
    for (const Resource& row : resources) {
        if (selectedIds.contains(row.id)) {
            append(row.nets, nets, newNets);
            append(row.domains, domains, newDomains);
        }
    }
    /* Слишком широкие сети (/12 и больше) уводят в туннель миллионы чужих
     * адресов: канал VPN забивается, и «тормозит всё». Порно-домены не
     * добавляются по решению владельца. Такие записи в правила не попадают —
     * вместо них показываем предупреждение. */
    QStringList broad;
    QStringList usableNets;
    for (const QString& net : newNets) {
        if (SplitRules::is_broad_network(net)) {
            broad << net;
        } else {
            usableNets << net;
        }
    }
    newNets = usableNets;
    QStringList adult;
    QStringList usableDomains;
    for (const QString& domain : newDomains) {
        if (SplitRules::is_adult_domain(domain)) {
            adult << domain;
        } else {
            usableDomains << domain;
        }
    }
    newDomains = usableDomains;

    if (!newNets.isEmpty()) {
        netsEdit->appendPlainText(newNets.join(QLatin1Char('\n')));
    }
    if (!newDomains.isEmpty()) {
        domainsEdit->appendPlainText(newDomains.join(QLatin1Char('\n')));
    }
    selectedIds.clear();
    refresh_imported();

    QString status = T("Добавлено: %1 сетей, %2 доменов.").arg(newNets.size()).arg(newDomains.size());
    if (!broad.isEmpty()) {
        status += QLatin1Char(' ') + T("Пропущено широких сетей: %1.").arg(broad.size());
        QStringList shown = broad.mid(0, 6);
        QMessageBox::warning(this, T("Слишком широкие сети"),
            T("Эти записи не добавлены, потому что они покрывают миллионы адресов "
               "и забирают в туннель чужой трафик:\n\n%1\n\n"
               "Если сервис действительно работает в таких диапазонах, добавьте нужные "
               "подсети вручную во вкладке «Правила».")
                .arg(shown.join(QLatin1Char('\n'))));
    }
    if (!adult.isEmpty()) {
        status += QLatin1Char(' ') + T("Пропущено порно-доменов: %1.").arg(adult.size());
        QStringList shownAdult = adult.mid(0, 6);
        QMessageBox::warning(this, T("Порно-ресурсы пропущены"),
            T("Эти записи не добавлены: порно-ресурсы не загружаются из списков "
               "и не добавляются в правила:\n\n%1")
                .arg(shownAdult.join(QLatin1Char('\n'))));
    }
    selectionStatus->setText(status);
}
