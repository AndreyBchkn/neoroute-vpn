/*
 * Copyright (C) 2014 Red Hat
 *
 * This file is part of openconnect-gui.
 *
 * openconnect-gui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "editdialog.h"
#include "../translate.h"
#include "VpnProtocolModel.h"
#include "common.h"
#include "logger.h"
#include "server_storage.h"
#include "splitrulesdialog.h"
#include "ui_editdialog.h"
#include <QComboBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QToolButton>
#include <QHBoxLayout>
#include <QLabel>
#include <QStyle>
#include <QPlainTextEdit>
#include <QItemSelectionModel>
#include <QListWidget>
#include <QMessageBox>
#include <QFormLayout>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QToolButton>
#include <QHBoxLayout>
#include <QLabel>
#include <QStyle>

#ifdef USE_SYSTEM_KEYS
extern "C" {
#include <gnutls/system-keys.h>
}
#endif

static int token_tab(int mode)
{
    // keep in sync with the indices of the QComboBox items in src/dialog/editdialog.ui
    switch (mode) {
    case OC_TOKEN_MODE_HOTP:
        return 0;
    case OC_TOKEN_MODE_TOTP:
        return 1;
    case OC_TOKEN_MODE_STOKEN:
        return 2;
    default:
        return -1;
    }
}

static int token_rtab[] = {
    // keep in sync with the indices of the QComboBox items in src/dialog/editdialog.ui
    OC_TOKEN_MODE_HOTP,  // [0]
    OC_TOKEN_MODE_TOTP,  // [1]
    OC_TOKEN_MODE_STOKEN // [2]
};

static int loglevel_tab(int mode)
{
    // keep in sync with the indices of the QComboBox items in src/dialog/editdialog.ui
    switch (mode) {
    case -1: //application default
        return 0;
    case PRG_ERR:
        return 1;
    case PRG_INFO:
        return 2;
    case PRG_DEBUG:
        return 3;
    case PRG_TRACE:
        return 4;
    default:
        return -1;
    }
}

static int loglevel_rtab[] = {
    // keep in sync with the indices of the QComboBox items in src/dialog/editdialog.ui
    -1,        // [0]
    PRG_ERR,   // [1]
    PRG_INFO,  // [2]
    PRG_DEBUG, // [3]
    PRG_TRACE  // [4]
};

void EditDialog::load_win_certs()
{
#ifdef USE_SYSTEM_KEYS
    QString prekey = ss->get_key_url();

    this->winCerts.clear();
    ui->loadWinCertList->clear();

    int ret = -1;
    gnutls_system_key_iter_t iter = nullptr;
    char* cert_url;
    char* key_url;
    char* label;
    int row = 0;
    int idx = -1;
    do {
        ret = gnutls_system_key_iter_get_info(&iter, GNUTLS_CRT_X509, &cert_url, &key_url, &label,
            nullptr, 0);
        if (ret >= 0) {
            win_cert_st st;
            QString l;
            if (label != nullptr)
                l = QString::fromUtf8(label);
            else
                l = QString::fromUtf8(cert_url);
            ui->loadWinCertList->addItem(l);
            if (prekey.isEmpty() == false) {
                if (QString::compare(prekey, QString::fromUtf8(key_url), Qt::CaseSensitive) == 0) {
                    ui->userCertEdit->setText(cert_url);
                    ui->userKeyEdit->setText(prekey);

                    idx = row;
                }
            }
            row++;

            st.label = l;
            st.key_url = QString::fromUtf8(key_url);
            st.cert_url = QString::fromUtf8(cert_url);
            this->winCerts.push_back(st);
        }
    } while (ret >= 0);

    if (idx != -1) {
        ui->loadWinCertList->setCurrentRow(idx);
        ui->loadWinCertList->item(idx)->setSelected(true);
    }
    gnutls_system_key_iter_deinit(iter);
#endif
}

EditDialog::EditDialog(QString server, QWidget* parent)
    : QDialog(parent)
    , ui(new Ui::EditDialog)
    , ss(new StoredServer())
{
    ui->setupUi(this);

    /* Modern spacing and Russian buttons */
    this->setMinimumSize(680, 800);
    this->resize(720, 880);
    if (ui->verticalLayout != nullptr) {
        ui->verticalLayout->setContentsMargins(18, 14, 18, 14);
        ui->verticalLayout->setSpacing(12);
    }
    ui->settingsProfileLayout->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    ui->settingsProfileLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    ui->settingsProfileLayout->setHorizontalSpacing(14);
    ui->settingsProfileLayout->setVerticalSpacing(8);
    if (auto* btn = ui->buttonBox->button(QDialogButtonBox::Save)) {
        btn->setText(T("Сохранить"));
    }
    if (auto* btn = ui->buttonBox->button(QDialogButtonBox::Cancel)) {
        btn->setText(T("Отмена"));
    }

    /* Section titles turn the dense form into readable blocks */
    const auto insert_title = [this](QWidget* before, const QString& text) {
        int row = -1;
        QFormLayout::ItemRole role = QFormLayout::FieldRole;
        ui->settingsProfileLayout->getWidgetPosition(before, &row, &role);
        if (row < 0) {
            return;
        }
        auto* label = new QLabel(text, this);
        label->setObjectName(QStringLiteral("sectionTitle"));
        ui->settingsProfileLayout->insertRow(row, label);
    };
    const auto insert_title_layout = [this](QLayout* before, const QString& text) {
        int row = -1;
        QFormLayout::ItemRole role = QFormLayout::FieldRole;
        ui->settingsProfileLayout->getLayoutPosition(before, &row, &role);
        if (row < 0) {
            return;
        }
        auto* label = new QLabel(text, this);
        label->setObjectName(QStringLiteral("sectionTitle"));
        ui->settingsProfileLayout->insertRow(row, label);
    };

    insert_title(ui->nameEdit, T("Подключение"));
    insert_title_layout(ui->userCertificateLayout, T("Сертификаты"));
    insert_title(ui->tokenEdit, T("Дополнительно"));
    insert_title(ui->batchModeBox, T("Поведение окна"));

    /* Header strip with app icon and title */
    auto* header = new QWidget(this);
    header->setObjectName(QStringLiteral("dialogHeader"));
    auto* headerLayout = new QHBoxLayout(header);
    headerLayout->setContentsMargins(16, 12, 16, 12);
    headerLayout->setSpacing(10);
    auto* headerIcon = new QLabel(header);
    headerIcon->setPixmap(this->style()->standardIcon(QStyle::SP_DriveNetIcon).pixmap(26, 26));
    headerLayout->addWidget(headerIcon);
    auto* headerTitle = new QLabel(T("Профиль подключения"), header);
    headerTitle->setObjectName(QStringLiteral("dialogTitle"));
    headerLayout->addWidget(headerTitle);
    headerLayout->addStretch(1);
    ui->verticalLayout->insertWidget(0, header);

    /* Icons instead of dots for file pickers */
    const QIcon folderIcon = this->style()->standardIcon(QStyle::SP_DirOpenIcon);
    const QList<QToolButton*> pickers = { ui->caCertButton, ui->vpncScriptButton, ui->userCertButton, ui->userKeyButton };
    for (QToolButton* button : pickers) {
        button->setIcon(folderIcon);
        button->setText(QString());
        button->setFixedSize(28, 28);
        button->setToolTip(T("Выбрать файл"));
        button->setIconSize(QSize(16, 16));
    }
    const QIcon trashIcon = this->style()->standardIcon(QStyle::SP_TrashIcon);
    const QList<QToolButton*> clears = { ui->caCertClear, ui->serverCertClear, ui->tokenClear, ui->groupnameClear, ui->userCertClear, ui->userKeyClear };
    for (QToolButton* button : clears) {
        button->setIcon(trashIcon);
        button->setText(QString());
        button->setFixedSize(28, 28);
        button->setIconSize(QSize(16, 16));
    }

    if (auto* save = ui->buttonBox->button(QDialogButtonBox::Save)) {
        save->setIcon(this->style()->standardIcon(QStyle::SP_DialogSaveButton));
        save->setObjectName(QStringLiteral("primaryButton"));
    }
    if (auto* cancel = ui->buttonBox->button(QDialogButtonBox::Cancel)) {
        cancel->setIcon(this->style()->standardIcon(QStyle::SP_DialogCancelButton));
    }

    /* Two-column layout: profile form on the left, certificates and behaviour on the right */
    ui->verticalLayout->removeItem(ui->settingsProfileLayout);
    ui->verticalLayout->removeWidget(ui->settingsTabWidget);
    ui->verticalLayout->removeWidget(ui->settingsGroupBox);

    auto* columns = new QHBoxLayout();
    columns->setSpacing(20);

    auto* leftColumn = new QVBoxLayout();
    leftColumn->setSpacing(8);
    leftColumn->addLayout(ui->settingsProfileLayout);
    leftColumn->addStretch(1);

    auto* rightColumn = new QVBoxLayout();
    rightColumn->setSpacing(8);
    auto* certificatesTitle = new QLabel(T("Сертификаты"), this);
    certificatesTitle->setObjectName(QStringLiteral("sectionTitle"));
    rightColumn->addWidget(certificatesTitle);
    ui->settingsTabWidget->setMinimumWidth(430);
    rightColumn->addWidget(ui->settingsTabWidget, 3);
    auto* behaviourTitle = new QLabel(T("Поведение окна"), this);
    behaviourTitle->setObjectName(QStringLiteral("sectionTitle"));
    rightColumn->addWidget(behaviourTitle);
    rightColumn->addWidget(ui->settingsGroupBox, 2);
    rightColumn->addStretch(1);

    columns->addLayout(leftColumn, 3);
    columns->addLayout(rightColumn, 2);
    ui->verticalLayout->insertLayout(1, columns, 1);

    /* The certificate section title inside the form is no longer needed */
    for (int row = 0; row < ui->settingsProfileLayout->rowCount(); row++) {
        if (auto* item = ui->settingsProfileLayout->itemAt(row, QFormLayout::SpanningRole)) {
            if (auto* label = qobject_cast<QLabel*>(item->widget())) {
                if (label->objectName() == QStringLiteral("sectionTitle") && label->text() == T("Сертификаты")) {
                    ui->settingsProfileLayout->removeItem(item);
                    label->hide();
                    label->deleteLater();
                    break;
                }
            }
        }
    }

    this->setMinimumSize(980, 620);
    this->resize(1100, 720);

    /* The "system store" tab was built with absolute geometry; give it a real layout */
    if (QWidget* page = ui->loadWinCertList->parentWidget()) {
        if (QWidget* holder = page->findChild<QWidget*>(QStringLiteral("layoutWidget"))) {
            holder->hide();
            holder->setParent(nullptr);
        }
        auto* storeLayout = new QVBoxLayout(page);
        storeLayout->setContentsMargins(8, 8, 8, 8);
        storeLayout->setSpacing(8);
        storeLayout->addWidget(ui->loadWinCertList, 1);
        auto* storeButtons = new QHBoxLayout();
        storeButtons->setSpacing(8);
        storeButtons->addStretch(1);
        storeButtons->addWidget(ui->loadWinCert);
        storeButtons->addWidget(ui->resetWinCertSelection);
        storeLayout->addLayout(storeButtons);
    }

    /* The system certificate store list must not turn into a tiny scroller */
    ui->loadWinCertList->setMinimumWidth(360);
    ui->loadWinCertList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    ui->loadWinCertList->setTextElideMode(Qt::ElideMiddle);
    ui->loadWinCertList->setWordWrap(false);
    for (QToolButton* button : { ui->loadWinCert, ui->resetWinCertSelection }) {
        button->setMinimumWidth(104);
        button->setToolButtonStyle(Qt::ToolButtonTextOnly);
        button->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    }

    /* Labels must not be clipped */
    for (int row = 0; row < ui->settingsProfileLayout->rowCount(); row++) {
        if (auto* item = ui->settingsProfileLayout->itemAt(row, QFormLayout::LabelRole)) {
            if (auto* label = qobject_cast<QLabel*>(item->widget())) {
                label->setMinimumWidth(150);
                label->setWordWrap(false);
            }
        }
    }

    VpnProtocolModel* model = new VpnProtocolModel(this);
    ui->protocolComboBox->setModel(model);

    if (ss->load(server) < 0) {
        QMessageBox::information(this,
            qApp->applicationName(),
            ss->m_last_err.isEmpty() ? T("Не удалось загрузить данные сервера") : ss->m_last_err);
    }

    ss->set_window(this);

    QString txt = ss->get_label();
    ui->nameEdit->setText(txt);
    if (txt.isEmpty() == true) {
        ui->nameEdit->setText(server);
    }
    ui->groupnameEdit->setText(ss->get_groupname());
    ui->usernameEdit->setText(ss->get_username());
    ui->gatewayEdit->setText(ss->get_server_gateway());
    ui->userCertHash->setText(ss->get_client_cert_pin());
    ui->caCertHash->setText(ss->get_ca_cert_pin());
    ui->batchModeBox->setChecked(ss->get_batch_mode());
    ui->minimizeBox->setChecked(ss->get_minimize());
    ui->useProxyBox->setChecked(ss->get_proxy());
    ui->disableUdpBox->setChecked(ss->get_disable_udp());
    ui->reconnectTimeoutSpinBox->setValue(ss->get_reconnect_timeout());
    ui->dtlsAttemptPeriodSpinBox->setValue(ss->get_dtls_reconnect_timeout());

    // Load the windows certificates
    load_win_certs();

    int type = ss->get_token_type();
    if (type >= 0) {
        ui->tokenBox->setCurrentIndex(token_tab(ss->get_token_type()));
        ui->tokenEdit->setText(ss->get_token_str());
    }

    ui->protocolComboBox->setCurrentIndex(model->findIndex(ss->get_protocol_name()));
    ui->interfaceNameEdit->setText(ss->get_interface_name());
    ui->vpncScriptEdit->setText(ss->get_vpnc_script_filename());

    type = loglevel_tab(ss->get_log_level());
    if (type != -1) {
        ui->loglevelBox->setCurrentIndex(type);
    }

    QString hash;
    ss->get_server_pin(hash);
    ui->serverCertHash->setText(hash);

    /* Split-tunnel rules live in a dedicated window */
    this->splitSummary = new QLabel(this);
    this->splitSummary->setWordWrap(true);
    this->splitSummary->setObjectName(QStringLiteral("splitSummary"));
    this->splitButton = new QPushButton(T("Правила туннеля…"), this);
    this->splitButton->setObjectName(QStringLiteral("accentButton"));
    this->splitButton->setIcon(this->style()->standardIcon(QStyle::SP_DriveNetIcon));
    this->splitButton->setIconSize(QSize(16, 16));
    this->splitButton->setMinimumHeight(32);
    this->splitButton->setToolTip(T("Выбрать сервисы, домены и подсети, которые идут через VPN"));
    auto* splitRow = new QHBoxLayout();
    splitRow->addWidget(this->splitSummary, 1);
    splitRow->addWidget(this->splitButton);
    ui->settingsProfileLayout->addRow(new QLabel(T("Туннель:"), this), splitRow);
    connect(this->splitButton, &QPushButton::clicked, this, &EditDialog::on_split_rules);
    this->update_split_summary();
}

EditDialog::~EditDialog()
{
    delete ui;
    delete ss;
}

QString EditDialog::getEditedProfileName() const
{
    return ss->get_label();
}

void EditDialog::on_buttonBox_accepted()
{
    if (ui->gatewayEdit->text().isEmpty() == true) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Укажите шлюз, например vpn.example.com:443"));
        return;
    }

    if (ui->nameEdit->text().isEmpty() == true) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Укажите название подключения, например «Моя компания»"));
        return;
    }

    if (ui->caCertEdit->text().isEmpty() == false) {
        if (ss->set_ca_cert(ui->caCertEdit->text()) != 0) {
            QMessageBox mbox;
            mbox.setText(T("Не удалось загрузить сертификат CA."));
            if (ss->m_last_err.isEmpty() == false)
                mbox.setInformativeText(ss->m_last_err);
            mbox.exec();
            return;
        } else {
            ui->caCertHash->setText(ss->get_ca_cert_pin());
        }
    }

    if (ui->userKeyEdit->text().isEmpty() == false) {
        if (ss->set_client_key(ui->userKeyEdit->text()) != 0) {
            QMessageBox mbox;
            mbox.setText(T("Не удалось загрузить ключ пользователя."));
            if (ss->m_last_err.isEmpty() == false)
                mbox.setInformativeText(ss->m_last_err);
            mbox.exec();
            return;
        }
    }

    if (ui->userCertEdit->text().isEmpty() == false) {
        if (ss->set_client_cert(ui->userCertEdit->text()) != 0) {
            QMessageBox mbox;
            mbox.setText(T("Не удалось загрузить сертификат пользователя."));
            if (ss->m_last_err.isEmpty() == false)
                mbox.setInformativeText(ss->m_last_err);
            mbox.exec();
            return;
        } else {
            ui->userCertHash->setText(ss->get_client_cert_pin());
        }
    }

    if (ss->client_is_complete() != true) {
        QMessageBox::information(this,
            qApp->applicationName(),
            T("Указан сертификат, но не указан ключ!"));
        return;
    }
    ss->set_label(ui->nameEdit->text());
    ss->set_username(ui->usernameEdit->text());
    ss->set_server_gateway(ui->gatewayEdit->text());
    /* Снятие ранее включённого «Запоминать пароль» — явный запрос на удаление.
     * Простое редактирование другого поля уже выключенного профиля удалять
     * старый зашифрованный пароль не должно. */
    const bool forgetPassword = ss->get_batch_mode() && !ui->batchModeBox->isChecked();
    ss->set_batch_mode(ui->batchModeBox->isChecked());
    if (forgetPassword) ss->clear_password();
    ss->set_minimize(ui->minimizeBox->isChecked());
    ss->set_proxy(ui->useProxyBox->isChecked());
    ss->set_disable_udp(ui->disableUdpBox->isChecked());
    ss->set_reconnect_timeout(ui->reconnectTimeoutSpinBox->value());
    ss->set_dtls_reconnect_timeout(ui->dtlsAttemptPeriodSpinBox->value());

    int type = ui->tokenBox->currentIndex();
    if (type != -1 && ui->tokenEdit->text().isEmpty() == false) {
        ss->set_token_str(ui->tokenEdit->text());
        ss->set_token_type(token_rtab[type]);
    } else {
        ss->set_token_str("");
        ss->set_token_type(-1);
    }

    ss->set_protocol_name(ui->protocolComboBox->currentData(ROLE_PROTOCOL_NAME).toString());
    ss->set_interface_name(ui->interfaceNameEdit->text());
    ss->set_vpnc_script_filename(ui->vpncScriptEdit->text());

    type = ui->loglevelBox->currentIndex();
    if (type == -1) {
        type = 0; //first entry is "application default"
    }
    ss->set_log_level(loglevel_rtab[type]);

    if (ss->save() != 0) {
        QMessageBox::warning(this, T("Не удалось сохранить профиль."), ss->m_last_err);
        return;
    }
    this->accept();
}

void EditDialog::on_buttonBox_rejected()
{
    this->reject();
}

void EditDialog::on_userCertButton_clicked()
{
    QString filename = QFileDialog::getOpenFileName(this,
        T("Открыть сертификат"), "",
        T("Файлы сертификатов (*.crt *.pem *.der *.p12)"));

    // FIXME: check empty result
    ui->userCertEdit->setText(filename);
}

void EditDialog::on_userKeyButton_clicked()
{
    QString filename = QFileDialog::getOpenFileName(this,
        T("Открыть закрытый ключ"), "",
        T("Файлы ключей (*.key *.pem *.der *.p8 *.p12)"));

    // FIXME: check empty result
    ui->userKeyEdit->setText(filename);
}

void EditDialog::on_caCertButton_clicked()
{
    QString filename = QFileDialog::getOpenFileName(this,
        T("Открыть сертификат"), "",
        T("Файлы сертификатов (*.crt *.pem *.der)"));

    // FIXME: check empty result
    ui->caCertEdit->setText(filename);
}

void EditDialog::on_userCertClear_clicked()
{
    ss->clear_cert();
    ui->userCertEdit->clear();
    ui->userCertHash->clear();
}

void EditDialog::on_userKeyClear_clicked()
{
    ss->clear_key();
    ui->userKeyEdit->clear();
}

void EditDialog::on_caCertClear_clicked()
{
    ss->clear_ca();
    ui->caCertEdit->clear();
    ui->caCertHash->clear();
}

void EditDialog::on_serverCertClear_clicked()
{
    ss->clear_server_pin();
    ui->serverCertHash->clear();
}

void EditDialog::on_tokenClear_clicked()
{
    ui->tokenBox->setCurrentIndex(-1);
    ui->tokenEdit->clear();
}

void EditDialog::on_groupnameClear_clicked()
{
    ss->clear_groupname();
    ui->groupnameEdit->clear();
}

void EditDialog::on_loadWinCert_clicked()
{
    int idx = ui->loadWinCertList->currentRow();
    win_cert_st st;
    if (idx < 0 || this->winCerts.size() <= (unsigned)idx)
        return;

    st = this->winCerts.at(idx);
    ui->userCertEdit->setText(st.cert_url);
    ui->userKeyEdit->setText(st.key_url);
}

void EditDialog::on_groupnameEdit_textChanged(const QString& arg1)
{
    ui->groupnameClear->setEnabled(!arg1.isEmpty());
}

void EditDialog::on_caCertEdit_textChanged(const QString& arg1)
{
    ui->caCertClear->setEnabled(!arg1.isEmpty());
}

void EditDialog::on_serverCertHash_textChanged(const QString& arg1)
{
    ui->serverCertClear->setEnabled(!arg1.isEmpty());
}

void EditDialog::on_tokenEdit_textChanged(const QString& arg1)
{
    ui->tokenClear->setEnabled(!arg1.isEmpty());
}

void EditDialog::on_userCertEdit_textChanged(const QString& arg1)
{
    ui->userCertClear->setEnabled(!arg1.isEmpty());
}

void EditDialog::on_userKeyEdit_textChanged(const QString& arg1)
{
    ui->userKeyClear->setEnabled(!arg1.isEmpty());
}

void EditDialog::on_loadWinCertList_itemSelectionChanged()
{
    ui->loadWinCert->setEnabled(!ui->loadWinCertList->selectedItems().empty());
}

void EditDialog::on_resetWinCertSelection_clicked()
{
    ui->loadWinCertList->setCurrentRow(-1);

    on_userCertClear_clicked();
    on_userKeyClear_clicked();
}

void EditDialog::on_vpncScriptButton_clicked()
{
#ifdef Q_OS_WIN32
    QString filter = T("Файлы JavaScript (*.js)");
#else
    QString filter = nullptr;
#endif

    QString filename = QFileDialog::getOpenFileName(this,
        T("Выбрать скрипт vpnc"),
        ui->vpncScriptEdit->text(),
        filter
    );

    if (! filename.isEmpty()) {
        filename = QDir::toNativeSeparators(filename);
        ui->vpncScriptEdit->setText(filename);
    }
}

void EditDialog::on_split_rules()
{
    SplitRulesDialog dlg(this->ss->get_split_mode(),
                         this->ss->get_split_nets(),
                         this->ss->get_split_domains(),
                         this->ss->get_split_watch_dns(),
                         this->ss->get_split_list_urls(),
                         this->ss->get_split_lists_auto(),
                         this);
    if (dlg.exec() == QDialog::Accepted) {
        this->ss->set_split_mode(dlg.get_mode());
        this->ss->set_split_nets(dlg.get_nets());
        this->ss->set_split_domains(dlg.get_domains());
        this->ss->set_split_watch_dns(dlg.get_watch_dns());
        this->ss->set_split_list_urls(dlg.get_list_urls());
        this->ss->set_split_lists_auto(dlg.get_lists_auto());
        this->update_split_summary();
    }
}

void EditDialog::update_split_summary()
{
    if (this->splitSummary == nullptr) {
        return;
    }
    if (this->ss->get_split_mode() != 1) {
        this->splitSummary->setText(T("Весь трафик через VPN"));
        return;
    }
    QStringList nets;
    for (const QString& line : this->ss->get_split_nets().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        if (!line.trimmed().isEmpty()) {
            nets << line.trimmed();
        }
    }
    QStringList domains;
    for (const QString& line : this->ss->get_split_domains().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        if (!line.trimmed().isEmpty()) {
            domains << line.trimmed();
        }
    }
    this->splitSummary->setText(T("Только выбранные: %1 сет., %2 дом.")
                                    .arg(nets.size())
                                    .arg(domains.size()));
}















