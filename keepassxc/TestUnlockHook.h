/*
 * kdbx-ai test-only unlock hook.
 *
 * This file is compiled only when KDBX_AI_TEST_UNLOCK is enabled.  It is not
 * part of the production child and must never be linked into a release build.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#ifndef KDBX_AI_TEST_UNLOCK_HOOK_H
#define KDBX_AI_TEST_UNLOCK_HOOK_H

#include <QJsonObject>
#include <QString>

namespace TestUnlockHook
{
    enum class Mode
    {
        None,
        Invalid,
        DirectPassword,
        Cancel,
        NativeAccept,
        NativeCancel,
    };

    // Reads test-only fields from the unlock request.  All test fields are
    // separate from the production "password" field, which is always rejected.
    Mode modeFor(const QJsonObject& request, QString* password);

    // Queues synthetic input for the next MasterPasswordDialog.
    void configureDialog(Mode mode, const QString& password);
} // namespace TestUnlockHook

#endif // KDBX_AI_TEST_UNLOCK_HOOK_H
