/*
 * kdbx-ai native master password prompt implementation.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#include "MasterPasswordDialog.h"

#include "SecureEventInput.h"

#include <QApplication>
#include <QDialogButtonBox>
#include <QGuiApplication>
#include <QLabel>
#include <QLineEdit>
#include <QTimer>
#include <QVBoxLayout>

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
namespace
{
    bool g_syntheticEnabled = false;
    bool g_syntheticAccepted = false;
    QString g_syntheticPassword;
} // namespace
#endif

MasterPasswordDialog::MasterPasswordDialog(QWidget* parent)
    : QDialog(parent)
{
    setWindowTitle(QStringLiteral("Unlock database"));
    setWindowFlag(Qt::WindowContextHelpButtonHint, false);
    setSizeGripEnabled(false);
    setModal(true);
    setWindowModality(Qt::ApplicationModal);

    // Fixed text only.  Nothing in this dialog is derived from the vault path,
    // the database contents, or a previous error.
    auto* label = new QLabel(QStringLiteral("Enter the master password."), this);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setAccessibleName(QStringLiteral("Master password prompt"));

    m_passwordEdit = new QLineEdit(this);
    m_passwordEdit->setEchoMode(QLineEdit::Password);
    m_passwordEdit->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhSensitiveData | Qt::ImhNoAutoUppercase
                                        | Qt::ImhNoPredictiveText);
    m_passwordEdit->setAccessibleName(QStringLiteral("Master password"));
    m_passwordEdit->setAccessibleDescription(QStringLiteral("Enter the master password."));
    m_passwordEdit->setMaxLength(4096);
    m_passwordEdit->setClearButtonEnabled(false);
    m_passwordEdit->setFocus();

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(m_passwordEdit, &QLineEdit::returnPressed, this, &QDialog::accept);

    auto* layout = new QVBoxLayout(this);
    layout->addWidget(label);
    layout->addWidget(m_passwordEdit);
    layout->addWidget(buttons);

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    if (g_syntheticEnabled) {
        const bool accepted = g_syntheticAccepted;
        QString password = g_syntheticPassword;

        g_syntheticEnabled = false;
        g_syntheticAccepted = false;
        g_syntheticPassword.fill(QChar(0));
        g_syntheticPassword.clear();

        QTimer::singleShot(0, this, [this, accepted, password]() mutable {
            if (!accepted) {
                QDialog::reject();
                return;
            }
            m_passwordEdit->setText(password);
            password.fill(QChar(0));
            QDialog::accept();
        });
    }
#endif
}

MasterPasswordDialog::~MasterPasswordDialog()
{
    wipePassword();
}

QString MasterPasswordDialog::takePassword()
{
    if (!m_passwordEdit) {
        return {};
    }

    const QString password = m_passwordEdit->text();
    wipePassword();
    return password;
}

void MasterPasswordDialog::wipePassword()
{
    if (!m_passwordEdit) {
        return;
    }

    const int length = m_passwordEdit->text().size();
    if (length > 0) {
        QString zeros(length, QChar(0));
        m_passwordEdit->setText(zeros);
        zeros.fill(QChar(0));
    }
    m_passwordEdit->clear();
}

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
void MasterPasswordDialog::setSyntheticResponse(bool enabled, bool accepted, const QString& password)
{
    g_syntheticEnabled = enabled;
    g_syntheticAccepted = accepted;
    g_syntheticPassword = password;
}
#endif

bool promptForMasterPassword(SecureEventInputGuard& secureInput, QString* password, QString* error)
{
    if (!password || !error) {
        return false;
    }

    if (!secureInput.isActive()) {
        *error = QStringLiteral("secure input unavailable");
        return false;
    }

    MasterPasswordDialog dialog;
    bool secureInputFailed = false;

#if defined(Q_OS_MACOS)
    if (QGuiApplication::platformName() == QLatin1String("cocoa")) {
        // Apple requires secure input to be released when the application is
        // not active.  Re-engage it if the user returns to the prompt.
        QObject::connect(qApp,
                         &QGuiApplication::applicationStateChanged,
                         &dialog,
                         [&secureInput, &dialog, &secureInputFailed](Qt::ApplicationState state) {
                             if (state == Qt::ApplicationInactive) {
                                 secureInput.release();
                             } else if (state == Qt::ApplicationActive && !secureInput.isActive()) {
                                 if (!secureInput.engage()) {
                                     secureInputFailed = true;
                                     dialog.reject();
                                 }
                             }
                         });
    }
#endif

    const int result = dialog.exec();
    if (result != QDialog::Accepted) {
        dialog.wipePassword();
        *error = secureInputFailed ? QStringLiteral("secure input lost") : QStringLiteral("unlock cancelled");
        return false;
    }

    *password = dialog.takePassword();
    if (password->isEmpty()) {
        password->fill(QChar(0));
        *error = QStringLiteral("empty master password");
        return false;
    }

    return true;
}
