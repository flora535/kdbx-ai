/*
 * Test-only checks for the password dialog widget path.
 */

#include "MasterPasswordDialog.h"
#include "SecureEventInput.h"

#include <QApplication>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QString>

#include <cstdio>

namespace
{
    bool enableInput()
    {
        return true;
    }

    bool failToEnableInput()
    {
        return false;
    }
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);

    MasterPasswordDialog dialog;
    auto* edit = dialog.findChild<QLineEdit*>();
    if (!edit) {
        std::fprintf(stderr, "no QLineEdit\n");
        return 1;
    }
    if (edit->echoMode() != QLineEdit::Password) {
        std::fprintf(stderr, "echo mode is not Password\n");
        return 2;
    }
    const auto hints = edit->inputMethodHints();
    if (!(hints & Qt::ImhHiddenText) || !(hints & Qt::ImhSensitiveData)
        || !(hints & Qt::ImhNoPredictiveText)) {
        std::fprintf(stderr, "input method hints missing hidden/sensitive/predictive\n");
        return 3;
    }

    const QString synthetic = QStringLiteral("synthetic-master-42");
    edit->setText(synthetic);
    QString taken = dialog.takePassword();
    if (taken != synthetic) {
        std::fprintf(stderr, "takePassword mismatch\n");
        return 4;
    }
    if (!edit->text().isEmpty()) {
        std::fprintf(stderr, "QLineEdit not wiped\n");
        return 5;
    }
    taken.fill(QChar(0));

    const QString sentinel = QStringLiteral("SENTINEL-PATH-/tmp/should-not-appear");
    for (auto* label : dialog.findChildren<QLabel*>()) {
        if (label->text().contains(sentinel)) {
            std::fprintf(stderr, "label leaked sentinel\n");
            return 6;
        }
    }
    if (dialog.windowTitle().contains(sentinel)) {
        std::fprintf(stderr, "title leaked sentinel\n");
        return 7;
    }
    if (dialog.findChildren<QDialogButtonBox*>().size() != 1) {
        std::fprintf(stderr, "missing button box\n");
        return 8;
    }

    QString password;
    QString error;
    SecureEventInputGuard unavailable(&failToEnableInput, nullptr);
    if (promptForMasterPassword(unavailable, &password, &error) || error != QLatin1String("secure input unavailable")) {
        return 9;
    }
    SecureEventInputGuard available(&enableInput, nullptr);
    MasterPasswordDialog::setSyntheticResponse(true, true, QString());
    if (promptForMasterPassword(available, &password, &error) || error != QLatin1String("empty master password")) {
        return 10;
    }
    MasterPasswordDialog::setSyntheticResponse(true, false, QString());
    if (promptForMasterPassword(available, &password, &error) || error != QLatin1String("unlock cancelled")) {
        return 11;
    }

    std::printf("dialog_ok echo=Password hints=0x%x title=%s\n",
                static_cast<unsigned>(hints),
                dialog.windowTitle().toLocal8Bit().constData());
    return 0;
}
