/*
 * kdbx-ai secure input guard.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#ifndef KDBX_AI_SECURE_EVENT_INPUT_H
#define KDBX_AI_SECURE_EVENT_INPUT_H

/*
 * RAII wrapper for the macOS Secure Event Input API.
 *
 * EnableSecureEventInput() is counted by the system, so every successful
 * enable must be paired with exactly one disable.  The constructor accepts
 * injected hooks so the guard can be exercised without changing global system
 * state; production callers use the default platform hooks.
 */
class SecureEventInputGuard
{
public:
    using EnableFunction = bool (*)();
    using DisableFunction = void (*)();

    SecureEventInputGuard();
    SecureEventInputGuard(EnableFunction enable, DisableFunction disable);
    ~SecureEventInputGuard();

    SecureEventInputGuard(const SecureEventInputGuard&) = delete;
    SecureEventInputGuard& operator=(const SecureEventInputGuard&) = delete;

    // Re-enter secure input after a temporary release (for example when the
    // application becomes inactive and active again).  Returns current state.
    bool engage();
    void release();
    bool isActive() const;

private:
    EnableFunction m_enable;
    DisableFunction m_disable;
    bool m_active = false;
};

#endif // KDBX_AI_SECURE_EVENT_INPUT_H
