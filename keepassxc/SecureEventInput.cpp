/*
 * kdbx-ai secure input guard implementation.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#include "SecureEventInput.h"

#include <QtGlobal>

#if defined(Q_OS_MACOS)
#include <Carbon/Carbon.h>
#endif

namespace
{
    bool platformEnable()
    {
#if defined(Q_OS_MACOS)
        return EnableSecureEventInput() == noErr;
#else
        // The child currently targets macOS.  Keep the guard inert elsewhere
        // so the core can still be built for diagnostics on other platforms.
        return true;
#endif
    }

    void platformDisable()
    {
#if defined(Q_OS_MACOS)
        DisableSecureEventInput();
#endif
    }
} // namespace

SecureEventInputGuard::SecureEventInputGuard()
    : SecureEventInputGuard(&platformEnable, &platformDisable)
{
}

SecureEventInputGuard::SecureEventInputGuard(EnableFunction enable, DisableFunction disable)
    : m_enable(enable)
    , m_disable(disable)
{
    engage();
}

SecureEventInputGuard::~SecureEventInputGuard()
{
    release();
}

bool SecureEventInputGuard::engage()
{
    if (m_active) {
        return true;
    }
    if (!m_enable) {
        return false;
    }

    m_active = m_enable();
    return m_active;
}

void SecureEventInputGuard::release()
{
    if (!m_active) {
        return;
    }

    m_active = false;
    if (m_disable) {
        m_disable();
    }
}

bool SecureEventInputGuard::isActive() const
{
    return m_active;
}
