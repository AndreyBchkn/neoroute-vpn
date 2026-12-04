#ifndef NEOHELPDIALOG_H
#define NEOHELPDIALOG_H

#include <QDialog>

/* Help window describing NeoRoute VPN features (modes, rules, catalog, lists). */
class NeoHelpDialog : public QDialog
{
    Q_OBJECT

public:
    explicit NeoHelpDialog(QWidget* parent = nullptr);
};

#endif // NEOHELPDIALOG_H
