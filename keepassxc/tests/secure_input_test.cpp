/*
 * Test-only checks for SecureEventInputGuard's enable/disable accounting.
 * Uses injected hooks so the test never changes global system state.
 */

#include "SecureEventInput.h"

#include <cstdio>

namespace
{
    int enableCalls = 0;
    int disableCalls = 0;

    bool enableHook()
    {
        ++enableCalls;
        return true;
    }

    void disableHook()
    {
        ++disableCalls;
    }

    bool failingEnableHook()
    {
        ++enableCalls;
        return false;
    }
} // namespace

int main()
{
    {
        SecureEventInputGuard guard(&enableHook, &disableHook);
        if (!guard.isActive() || enableCalls != 1 || disableCalls != 0) {
            return 1;
        }
        guard.release();
        guard.release();
        if (guard.isActive() || disableCalls != 1) {
            return 2;
        }
        if (!guard.engage() || enableCalls != 2 || disableCalls != 1) {
            return 3;
        }
    }
    if (enableCalls != 2 || disableCalls != 2) {
        return 4;
    }

    {
        SecureEventInputGuard guard(&failingEnableHook, &disableHook);
        if (guard.isActive() || disableCalls != 2) {
            return 5;
        }
    }

    std::printf("secure_input_ok enables=%d disables=%d\n", enableCalls, disableCalls);
    return 0;
}
