/*
 * kdbx-ai test-only unlock hook implementation.
 *
 * This file is compiled only when KDBX_AI_TEST_UNLOCK is enabled.  It is not
 * part of the production child and must never be linked into a release build.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#include "TestUnlockHook.h"

#include "MasterPasswordDialog.h"

namespace TestUnlockHook
{
    Mode modeFor(const QJsonObject& request, QString* password)
    {
        if (!password) {
            return Mode::Invalid;
        }
        password->clear();

        const auto nativeValue = request.value(QStringLiteral("test_native"));
        if (!nativeValue.isUndefined() && !nativeValue.isBool()) {
            return Mode::Invalid;
        }
        const bool native = nativeValue.toBool(false);

        const auto passwordValue = request.value(QStringLiteral("test_password"));
        const auto cancelValue = request.value(QStringLiteral("test_cancel"));

        const bool hasPassword = !passwordValue.isUndefined();
        const bool hasCancel = !cancelValue.isUndefined();

        if (hasPassword && hasCancel) {
            return Mode::Invalid;
        }

        if (hasPassword) {
            if (!passwordValue.isString()) {
                return Mode::Invalid;
            }
            *password = passwordValue.toString();
            return native ? Mode::NativeAccept : Mode::DirectPassword;
        }

        if (hasCancel) {
            if (!cancelValue.isBool()) {
                return Mode::Invalid;
            }
            if (!cancelValue.toBool()) {
                return native ? Mode::Invalid : Mode::None;
            }
            return native ? Mode::NativeCancel : Mode::Cancel;
        }

        return native ? Mode::Invalid : Mode::None;
    }

    void configureDialog(Mode mode, const QString& password)
    {
        if (mode == Mode::NativeAccept) {
            MasterPasswordDialog::setSyntheticResponse(true, true, password);
        } else if (mode == Mode::NativeCancel) {
            MasterPasswordDialog::setSyntheticResponse(true, false, QString());
        }
    }
} // namespace TestUnlockHook
