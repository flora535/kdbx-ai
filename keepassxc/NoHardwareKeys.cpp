// SPDX-License-Identifier: GPL-3.0-or-later
// The headless broker has no hardware discovery or challenge transport.
#include "keys/drivers/YubiKey.h"

QMutex YubiKey::s_interfaceMutex;

YubiKey::YubiKey() = default;

YubiKey* YubiKey::instance()
{
    static YubiKey unavailable;
    return &unavailable;
}

bool YubiKey::isInitialized() { return false; }
bool YubiKey::findValidKeys() { return false; }
void YubiKey::findValidKeysAsync() {}
YubiKey::KeyMap YubiKey::foundKeys() { return {}; }
int YubiKey::connectedKeys() { return 0; }
QString YubiKey::errorMessage() { return {}; }
bool YubiKey::testChallenge(YubiKeySlot, bool*) { return false; }

YubiKey::ChallengeResult YubiKey::challenge(YubiKeySlot, const QByteArray&, Botan::secure_vector<char>&)
{
    return ChallengeResult::YCR_ERROR;
}
