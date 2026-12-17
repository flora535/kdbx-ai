#include "MacKeychain.h"
#include "PasswordChange.h"
#include <QCoreApplication>
#include <QFile>
#include <botan/mem_ops.h>
#include <cstring>

namespace {
void wipe(QString& value) {
    Botan::secure_scrub_memory(value.data(), size_t(value.size()) * sizeof(QChar));
    value.clear();
}

// Explicit file-based Keychain and per-executable ACLs are required for
// self-signed installations. Never fall through to the user's search list.
class Grant {
public:
    Grant(const QByteArray& account, SecKeychainRef selected) {
        if (account.isEmpty()) return;
        if (selected) {
            keychain = selected;
            CFRetain(keychain);
        } else if (SecKeychainCopyDefault(&keychain) != errSecSuccess) {
            return;
        }
        auto name = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(account.constData()),
                                             account.size(), kCFStringEncodingUTF8, false);
        if (!name) return;
        const void* keys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
        const void* values[] = {kSecClassGenericPassword, CFSTR("com.kdbx-ai.unattended"), name};
        attributes = CFDictionaryCreate(nullptr, keys, values, 3,
                                        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFRelease(name);
    }
    ~Grant() {
        if (attributes) CFRelease(attributes);
        if (keychain) CFRelease(keychain);
    }
    Grant(const Grant&) = delete;
    Grant& operator=(const Grant&) = delete;

    OSStatus read(QByteArray& bytes) const {
        if (!attributes) return errSecNotAvailable;
        auto query = search();
        CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
        CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
        CFTypeRef result = nullptr;
        OSStatus status = SecItemCopyMatching(query, &result);
        CFRelease(query);
        if (status == errSecSuccess) {
            if (!result || CFGetTypeID(result) != CFDataGetTypeID()) status = errSecDecode;
            else {
                auto data = static_cast<CFDataRef>(result);
                if (CFDataGetLength(data) > 16384 + 65) status = errSecDecode;
                else bytes = QByteArray(reinterpret_cast<const char*>(CFDataGetBytePtr(data)), int(CFDataGetLength(data)));
            }
        }
        if (result) CFRelease(result);
        return status;
    }

    OSStatus write(const QByteArray& bytes, SecAccessRef access) const {
        if (!attributes) return errSecNotAvailable;
        auto data = CFDataCreateWithBytesNoCopy(nullptr, reinterpret_cast<const UInt8*>(bytes.constData()),
                                                 bytes.size(), kCFAllocatorNull);
        OSStatus status;
        if (access) {
            auto add = CFDictionaryCreateMutableCopy(nullptr, 0, attributes);
            CFDictionarySetValue(add, kSecUseKeychain, keychain);
            CFDictionarySetValue(add, kSecAttrAccess, access);
            CFDictionarySetValue(add, kSecValueData, data);
            status = SecItemAdd(add, nullptr);
            CFRelease(add);
        } else {
            // The account already identifies the signer. Replacing the ACL here
            // invokes SecKeychainItemSetAccess, even on a same-signer refresh.
            auto query = search();
            auto changes = CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks,
                                                      &kCFTypeDictionaryValueCallBacks);
            CFDictionarySetValue(changes, kSecValueData, data);
            status = SecItemUpdate(query, changes);
            CFRelease(changes);
            CFRelease(query);
        }
        CFRelease(data);
        return status;
    }

private:
    CFMutableDictionaryRef search() const {
        auto query = CFDictionaryCreateMutableCopy(nullptr, 0, attributes);
        const void* refs[] = {keychain};
        auto list = CFArrayCreate(nullptr, refs, 1, &kCFTypeArrayCallBacks);
        CFDictionarySetValue(query, kSecMatchSearchList, list);
        CFRelease(list);
        return query;
    }
    CFDictionaryRef attributes = nullptr;
    SecKeychainRef keychain = nullptr;
};
} // namespace

QString macKeychainUnavailable(SecKeychainRef keychain) {
    SecKeychainStatus status = 0;
    if (SecKeychainSetUserInteractionAllowed(false) != errSecSuccess
        || SecKeychainGetStatus(keychain, &status) != errSecSuccess)
        return QStringLiteral("keychain_unavailable");
    if (!(status & kSecUnlockStateStatus)) return QStringLiteral("keychain_locked");
    return {};
}

bool loadMacPassword(const QByteArray& account, const QByteArray& policy, QString* password,
                     QString* error, SecKeychainRef keychain) {
    const QString unavailable = macKeychainUnavailable(keychain);
    if (!unavailable.isEmpty()) {
        *error = unavailable;
        return false;
    }
    QByteArray bytes;
    if (Grant(account, keychain).read(bytes) != errSecSuccess) {
        *error = QStringLiteral("keychain authorization required");
        return false;
    }
    bool ok = policy.size() == 64 && bytes.size() > 65 && bytes[64] == '\n'
        && std::memcmp(bytes.constData(), policy.constData(), 64) == 0;
    if (ok) {
        const auto raw = bytes.constData() + 65;
        *password = QString::fromUtf8(raw, bytes.size() - 65);
        QByteArray encoded = password->toUtf8();
        ok = !password->contains(QChar(0)) && encoded == QByteArray::fromRawData(raw, bytes.size() - 65);
        Botan::secure_scrub_memory(encoded.data(), size_t(encoded.size()));
    }
    Botan::secure_scrub_memory(bytes.data(), size_t(bytes.size()));
    if (!ok) {
        wipe(*password);
        *error = QStringLiteral("keychain credential invalid");
    }
    return ok;
}

bool storeMacPassword(const QByteArray& account, const QByteArray& policy, const QString& password,
                      SecKeychainRef keychain, bool allowCreate) {
    if (account.isEmpty() || policy.size() != 64 || password.isEmpty()) return false;
    if (!macKeychainUnavailable(keychain).isEmpty()) return false;
    Grant grant(account, keychain);
    QByteArray existing;
    const auto found = grant.read(existing);
    SecAccessRef access = nullptr;
    if (found == errSecItemNotFound && allowCreate) {
        const auto executable = QFile::encodeName(QCoreApplication::applicationFilePath());
        SecTrustedApplicationRef trusted = nullptr;
        if (SecTrustedApplicationCreateFromPath(executable.constData(), &trusted) != errSecSuccess) return false;
        const void* refs[] = {trusted};
        auto applications = CFArrayCreate(nullptr, refs, 1, &kCFTypeArrayCallBacks);
        const auto status = SecAccessCreate(CFSTR("KDBX AI master password"), applications, &access);
        CFRelease(applications);
        CFRelease(trusted);
        if (status != errSecSuccess || !access) return false;
    } else if (found != errSecSuccess) return false;
    QByteArray encoded = password.toUtf8();
    QByteArray bytes;
    bytes.reserve(encoded.size() + 65);
    bytes.append(policy).append('\n').append(encoded);
    Botan::secure_scrub_memory(encoded.data(), size_t(encoded.size()));
    // A matching service/account alone is not proof that we created this item.
    // Re-pairing keeps the password, while rotation keeps the binding.
    const bool recognized = existing.size() > 65 && existing[64] == '\n'
        && (existing.startsWith(policy)
            || (existing.size() == bytes.size()
                && std::memcmp(existing.constData() + 65, bytes.constData() + 65, size_t(bytes.size() - 65)) == 0));
    const bool saved = existing == bytes || ((access || recognized) && grant.write(bytes, access) == errSecSuccess);
    Botan::secure_scrub_memory(existing.data(), size_t(existing.size()));
    Botan::secure_scrub_memory(bytes.data(), size_t(bytes.size()));
    if (access) CFRelease(access);
    return saved;
}

QJsonObject changeMacPassword(const QString& vault, SecKeychainRef keychain) {
    const auto failure = [](const char* code) {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromLatin1(code)}};
    };
    const auto unavailable = macKeychainUnavailable(keychain);
    if (!unavailable.isEmpty()) return QJsonObject{{"ok", false}, {"error", unavailable}};
    const QByteArray account = macGrantAccount(vault);
    if (account.isEmpty()) return failure("keychain_authorization_required");
    Grant grant(account, keychain);
    QByteArray bytes;
    const auto found = grant.read(bytes);
    QByteArray policy;
    if (found == errSecSuccess) {
        bool valid = bytes.size() > 65 && bytes.size() <= 16384 + 65 && bytes[64] == '\n';
        for (int i = 0; valid && i < 64; ++i)
            valid = (bytes[i] >= '0' && bytes[i] <= '9') || (bytes[i] >= 'a' && bytes[i] <= 'f');
        if (valid) policy = bytes.left(64);
        Botan::secure_scrub_memory(bytes.data(), size_t(bytes.size()));
        if (!valid) return failure("keychain_credential_invalid");
    } else if (found != errSecItemNotFound) {
        return failure("keychain_authorization_required");
    }
    CredentialWriter save;
    if (!policy.isEmpty()) save = [&account, &policy, keychain](const QString& master) {
        // Rotation preserves the existing ACL; replacing it requires another Keychain authorization.
        if (!storeMacPassword(account, policy, master, keychain, false)) return false;
        QString readback, error;
        const bool verified = loadMacPassword(account, policy, &readback, &error, keychain) && readback == master;
        wipe(readback);
        return verified;
    };
    return changeMasterPassword(vault, save);
}
