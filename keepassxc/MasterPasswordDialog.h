/*
 * kdbx-ai native master password prompt.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#ifndef KDBX_AI_MASTER_PASSWORD_DIALOG_H
#define KDBX_AI_MASTER_PASSWORD_DIALOG_H

#include <QDialog>
#include <QString>

class QLineEdit;
class SecureEventInputGuard;

/*
 * Small modal dialog whose only data-bearing widget is a QLineEdit in
 * QLineEdit::Password echo mode.  It deliberately never receives or displays
 * the vault path, entry metadata, an error message from the database, or the
 * password itself.
 */
class MasterPasswordDialog : public QDialog
{
    Q_OBJECT

public:
    explicit MasterPasswordDialog(QWidget* parent = nullptr);
    ~MasterPasswordDialog() override;

    // Returns the entered password and wipes the widget text.  The caller owns
    // the returned QString and must wipe it after key derivation.
    QString takePassword();

    // Best-effort overwrite of the QLineEdit text before closing or reusing it.
    void wipePassword();

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    /*
     * Test-only synthetic input.  When enabled, the next dialog fills the real
     * QLineEdit (or rejects) from a queued timer, so tests exercise the same
     * widget path without a human or an external UI automation tool.
     */
    static void setSyntheticResponse(bool enabled, bool accepted, const QString& password);
#endif

private:
    QLineEdit* m_passwordEdit = nullptr;
};

/*
 * Shows the modal prompt with an active secure-input guard and releases secure
 * input if the application becomes inactive.
 *
 * Returns false with a fixed error string on cancellation, secure-input
 * failure, or an empty password.  On success, password receives the text and
 * the caller must wipe it.
 */
bool promptForMasterPassword(SecureEventInputGuard& secureInput, QString* password, QString* error);

#endif // KDBX_AI_MASTER_PASSWORD_DIALOG_H
