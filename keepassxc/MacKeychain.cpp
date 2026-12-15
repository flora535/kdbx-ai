#include "MacKeychain.h"
#ifdef Q_OS_MACOS
#include "ChildSession.h"
#include "VaultCollection.h"
#include "MacBroker.h"
#include "PasswordChange.h"
#include <Security/Security.h>
#include <botan/mem_ops.h>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QUrl>
#include <QRegularExpression>
#include <array>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <readpassphrase.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr char SERVICE[] = "com.kdbx-ai.unattended";

int fail(const char* code) {
    std::printf("{\"ok\":false,\"error\":\"%s\"}\n", code);
    return 1;
}

void wipe(QString& value) {
    Botan::secure_scrub_memory(value.data(), size_t(value.size()) * sizeof(QChar));
    value.clear();
}

bool rootOwnedTree(const QString& directory) {
    if (QFileInfo(directory).canonicalFilePath() != QDir::cleanPath(directory)) return false;
    for (QString path = directory; !path.isEmpty();) {
        const QFileInfo info(path);
        if (info.ownerId() != 0 || (info.permissions() & (QFile::WriteGroup | QFile::WriteOther))) return false;
        const QString parent = info.absolutePath();
        if (parent == path) break;
        path = parent;
    }
    QDirIterator files(directory, QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden, QDirIterator::Subdirectories);
    while (files.hasNext()) {
        files.next();
        const QFileInfo info = files.fileInfo();
        if (info.isSymLink() || info.ownerId() != 0
            || (info.permissions() & (QFile::WriteGroup | QFile::WriteOther))) return false;
    }
    return true;
}

bool trustedInstallation() {
    const QString exe = QFileInfo(QCoreApplication::applicationFilePath()).canonicalFilePath();
    const QFileInfo executable(exe);
    if (executable.fileName() != QLatin1String("kdbx-ai-vault")
        || !rootOwnedTree(executable.absolutePath())) return false;
    SecCodeRef self = nullptr;
    SecStaticCodeRef code = nullptr;
    CFDictionaryRef signing = nullptr;
    bool ok = SecCodeCopySelf(kSecCSDefaultFlags, &self) == errSecSuccess
        && SecCodeCopyStaticCode(self, kSecCSDefaultFlags, &code) == errSecSuccess
        && SecStaticCodeCheckValidity(code, kSecCSStrictValidate, nullptr) == errSecSuccess
        && SecCodeCopySigningInformation(code, kSecCSSigningInformation, &signing) == errSecSuccess;
    int flags = 0;
    if (ok) {
        auto number = static_cast<CFNumberRef>(CFDictionaryGetValue(signing, kSecCodeInfoFlags));
        ok = number && CFNumberGetValue(number, kCFNumberIntType, &flags) && (flags & kSecCodeSignatureRuntime);
        const auto entitlements = static_cast<CFDictionaryRef>(CFDictionaryGetValue(signing, kSecCodeInfoEntitlementsDict));
        ok = ok && (!entitlements || CFDictionaryGetCount(entitlements) == 0);
    }
    if (signing) CFRelease(signing);
    if (code) CFRelease(code);
    if (self) CFRelease(self);
    return ok;
}

bool readFile(const QString& path, QByteArray& bytes, int limit) {
    const QByteArray name = QFile::encodeName(path);
    const int fd = ::open(name.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st{};
    QFile file;
    if (::fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid()
        || (st.st_mode & ((limit == 32 || limit == 65536) ? 0077 : 0022)) || st.st_size > limit
        || !file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    bytes = file.read(limit + 1);
    return bytes.size() <= limit && file.error() == QFile::NoError;
}

} // namespace

QByteArray macGrantAccount(const QString& vault) {
    // The ACL enforces the designated requirement. Namespace grants by the
    // same leaf certificate and broker ID so a new signer cannot replace them.
    static const QByteArray identity = [] {
        SecCodeRef self = nullptr;
        CFDictionaryRef info = nullptr;
        QByteArray hash;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &self) == errSecSuccess
            && SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info) == errSecSuccess) {
            auto chain = static_cast<CFArrayRef>(CFDictionaryGetValue(info, kSecCodeInfoCertificates));
            auto identifier = CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
            if (chain && CFArrayGetCount(chain) > 0) {
                if (identifier && CFEqual(identifier, CFSTR("com.kdbx-ai.broker"))) {
                    auto leaf = (SecCertificateRef)CFArrayGetValueAtIndex(chain, 0);
                    CFDataRef der = SecCertificateCopyData(leaf);
                    if (der) {
                        hash = QByteArrayLiteral("com.kdbx-ai.broker:") + QCryptographicHash::hash(
                            QByteArray::fromRawData(reinterpret_cast<const char*>(CFDataGetBytePtr(der)),
                                                    int(CFDataGetLength(der))), QCryptographicHash::Sha256);
                        CFRelease(der);
                    }
                }
            } else {
                // Ad hoc development binaries never share grants across builds.
                auto value = static_cast<CFDataRef>(CFDictionaryGetValue(info, kSecCodeInfoUnique));
                if (value && CFGetTypeID(value) == CFDataGetTypeID())
                    hash = QByteArray(reinterpret_cast<const char*>(CFDataGetBytePtr(value)), int(CFDataGetLength(value)));
            }
        }
        if (info) CFRelease(info);
        if (self) CFRelease(self);
        return hash;
    }();
    if (identity.isEmpty() || vault.isEmpty()) return {};
    return QCryptographicHash::hash(vault.toUtf8() + '\0' + identity, QCryptographicHash::Sha256).toHex();
}

bool loadMacPassword(const QByteArray& account, const QByteArray& policy, QString* password, QString* error, SecKeychainRef keychain) {
    if (account.isEmpty()) {
        *error = QStringLiteral("keychain authorization required");
        return false;
    }
    // Background tasks fail closed rather than opening a Keychain prompt.
    SecKeychainSetUserInteractionAllowed(false);
    UInt32 length = 0;
    void* data = nullptr;
    const OSStatus status = SecKeychainFindGenericPassword(keychain, sizeof(SERVICE) - 1, SERVICE,
        UInt32(account.size()), account.constData(), &length, &data, nullptr);
    if (status != errSecSuccess) {
        *error = QStringLiteral("keychain authorization required");
        return false;
    }
    bool ok = length > 65 && length <= 16384 + 65
        && std::memcmp(data, policy.constData(), 64) == 0 && static_cast<const char*>(data)[64] == '\n';
    if (ok) {
        const auto raw = static_cast<const char*>(data) + 65;
        *password = QString::fromUtf8(raw, int(length) - 65);
        ok = !password->contains(QChar(0)) && password->toUtf8() == QByteArray(raw, int(length) - 65);
    }
    Botan::secure_scrub_memory(data, length);
    SecKeychainItemFreeContent(nullptr, data);
    if (!ok) {
        wipe(*password);
        *error = QStringLiteral("keychain credential invalid");
    }
    return ok;
}

bool storeMacPassword(const QByteArray& account, const QByteArray& policy, const QString& password,
                      SecKeychainRef keychain, bool refreshAccess) {
    if (account.isEmpty()) return false;
    const QByteArray executable = QFile::encodeName(QCoreApplication::applicationFilePath());
    SecTrustedApplicationRef trusted = nullptr;
    SecAccessRef access = nullptr;
    SecKeychainItemRef item = nullptr;
    CFArrayRef applications = nullptr;
    QByteArray bytes = policy + '\n' + password.toUtf8();
    OSStatus status = SecTrustedApplicationCreateFromPath(executable.constData(), &trusted);
    if (status == errSecSuccess) {
        const void* values[] = {trusted};
        applications = CFArrayCreate(nullptr, values, 1, &kCFTypeArrayCallBacks);
        status = SecAccessCreate(CFSTR("KDBX AI master password"), applications, &access);
    }
    if (status == errSecSuccess) {
        status = SecKeychainFindGenericPassword(keychain, sizeof(SERVICE) - 1, SERVICE,
            UInt32(account.size()), account.constData(), nullptr, nullptr, &item);
        if (status == errSecItemNotFound) {
            SecKeychainAttribute attributes[] = {
                {kSecServiceItemAttr, sizeof(SERVICE) - 1, const_cast<char*>(SERVICE)},
                {kSecAccountItemAttr, UInt32(account.size()), const_cast<char*>(account.constData())}
            };
            SecKeychainAttributeList list{2, attributes};
            status = SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &list,
                UInt32(bytes.size()), bytes.constData(), keychain, access, &item);
        } else if (status == errSecSuccess) {
            status = SecKeychainItemModifyAttributesAndData(item, nullptr, UInt32(bytes.size()), bytes.constData());
            if (status == errSecSuccess && refreshAccess) status = SecKeychainItemSetAccess(item, access);
        }
    }
    Botan::secure_scrub_memory(bytes.data(), size_t(bytes.size()));
    if (item) CFRelease(item);
    if (access) CFRelease(access);
    if (applications) CFRelease(applications);
    if (trusted) CFRelease(trusted);
    return status == errSecSuccess;
}

QJsonObject changeMacPassword(const QString& vault, SecKeychainRef keychain) {
    const auto failure = [](const char* code) {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromLatin1(code)}};
    };
    const QByteArray account = macGrantAccount(vault);
    if (account.isEmpty()) return failure("keychain_authorization_required");
    UInt32 length = 0;
    void* data = nullptr;
    const OSStatus found = SecKeychainFindGenericPassword(keychain, sizeof(SERVICE) - 1, SERVICE,
        UInt32(account.size()), account.constData(), &length, &data, nullptr);
    QByteArray policy;
    if (found == errSecSuccess) {
        const QByteArray prefix(static_cast<const char*>(data), int(qMin(length, UInt32(65))));
        bool valid = length > 65 && length <= 16384 + 65 && prefix.size() == 65 && prefix[64] == '\n';
        for (int i = 0; valid && i < 64; ++i)
            valid = (prefix[i] >= '0' && prefix[i] <= '9') || (prefix[i] >= 'a' && prefix[i] <= 'f');
        if (valid) policy = prefix.left(64);
        Botan::secure_scrub_memory(data, length);
        SecKeychainItemFreeContent(nullptr, data);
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

int runMacCommand(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--chrome-reload") == 0) {
        if (argc != 5 || getuid() == 0) return fail("invalid_arguments");
        if (!trustedInstallation()) return fail("trusted_installation_required");
        return runMacExtensionReload(QString::fromLocal8Bit(argv[2]), QString::fromLocal8Bit(argv[3]),
                                     QString::fromLocal8Bit(argv[4]));
    }
    if (argc > 1 && std::strcmp(argv[1], "--chrome-host") == 0) {
        if (argc < 5) return 1;
        return runMacNativeHost(QString::fromLocal8Bit(argv[2]), QString::fromLocal8Bit(argv[3]),
                                QString::fromLocal8Bit(argv[4]));
    }
    const bool enroll = argc > 1 && std::strcmp(argv[1], "--mac-enroll") == 0;
    const bool create = enroll && argc == 7 && std::strcmp(argv[6], "--create") == 0;
    const bool serve = argc > 1 && std::strcmp(argv[1], "--mac-serve") == 0;
    const bool check = argc > 1 && std::strcmp(argv[1], "--mac-check") == 0;
    const bool passwd = argc > 1 && std::strcmp(argv[1], "--mac-passwd") == 0;
    if (!enroll && !serve && !check && !passwd) return -1;
    if (argc != (passwd ? 3 : (create ? 7 : 6)) || getuid() == 0) return fail("invalid_arguments");
    if (!trustedInstallation()) return fail("trusted_installation_required");
    if (passwd && QFileInfo(QString::fromLocal8Bit(argv[2])).isSymLink()) return fail("unsafe_vault");
    const QFileInfo selected(QString::fromLocal8Bit(argv[2]));
    const QString vault = create ? QDir::cleanPath(selected.absoluteFilePath()) : selected.canonicalFilePath();
    if (create && (selected.isSymLink() || selected.exists())) return fail("vault_already_exists");
    if (!serve && (vault.isEmpty() || (!create && !QFileInfo(vault).isFile()))) return fail("vault_unreadable");
    if (passwd) {
        const auto reply = changeMacPassword(vault);
        std::puts(QJsonDocument(reply).toJson(QJsonDocument::Compact).constData());
        return reply.value(QStringLiteral("ok")).toBool() ? 0 : 1;
    }
    QByteArray config, pairKey;
    if (!readFile(QString::fromLocal8Bit(argv[3]), config, 128 * 1024)
        || !validMacConfiguration(config)
        || !readFile(QString::fromLocal8Bit(argv[4]), pairKey, 32) || pairKey.size() != 32)
        return fail("invalid_configuration");
    const QFileInfo keyInfo(QString::fromLocal8Bit(argv[4]));
    QByteArray identity;
    if (!readFile(keyInfo.absolutePath() + QLatin1Char('/') + keyInfo.completeBaseName()
                  + QStringLiteral(".identity.json"), identity, 16384)) return fail("chrome_pairing_required");
    const auto paired = QJsonDocument::fromJson(identity).object();
    const QString extension = paired.value(QStringLiteral("extension_dir")).toString();
    const QString extensionId = paired.value(QStringLiteral("extension_id")).toString();
    QByteArray derived = QCryptographicHash::hash(QFile::encodeName(extension), QCryptographicHash::Sha256).toHex().left(32);
    for (auto& character : derived) {
        character = character <= '9' ? char('a' + character - '0') : char('k' + character - 'a');
    }
    if (extensionId != QString::fromLatin1(derived) || !rootOwnedTree(extension)
        || !QFileInfo(extension + QStringLiteral("/manifest.json")).isFile()) return fail("trusted_extension_required");
    auto bindingFor = [config, pairKey, identity](const QString& selectedVault, const QString& selectedId) {
        const QJsonObject binding{{QStringLiteral("vault"), selectedVault}, {QStringLiteral("vault_id"), selectedId},
            {QStringLiteral("config"), QString::fromLatin1(QCryptographicHash::hash(config, QCryptographicHash::Sha256).toHex())},
            {QStringLiteral("pair_key"), QString::fromLatin1(QCryptographicHash::hash(pairKey, QCryptographicHash::Sha256).toHex())},
            {QStringLiteral("chrome_identity"), QString::fromLatin1(QCryptographicHash::hash(identity, QCryptographicHash::Sha256).toHex())}};
        return QCryptographicHash::hash(QJsonDocument(binding).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex();
    };
    if (serve) {
        QByteArray bytes;
        if (!readFile(QString::fromLocal8Bit(argv[2]), bytes, 65536)) return fail("invalid_vault_registry");
        const auto document = QJsonDocument::fromJson(bytes);
        const auto registry = document.object();
        if (!document.isObject() || registry.size() != 2 || registry.value(QStringLiteral("version")) != QJsonValue(1)
            || !registry.value(QStringLiteral("vaults")).isArray()) return fail("invalid_vault_registry");
        VaultCollection vaults(registry.value(QStringLiteral("vaults")).toArray(), [bindingFor](const QString& path, const QString& id) {
            const QByteArray account = macGrantAccount(path);
            const QByteArray policy = bindingFor(path, id);
            return [account, policy](QString* password, QString* error) { return loadMacPassword(account, policy, password, error); };
        });
        if (!vaults.valid()) return fail("invalid_vault_registry");
        return runMacBroker(vaults, config, pairKey, extensionId, QString::fromLocal8Bit(argv[5]));
    }
    const QByteArray account = macGrantAccount(vault);
    if (account.isEmpty()) return fail("keychain_authorization_required");
    const QString vaultId = QString::fromLocal8Bit(argv[5]);
    static const QRegularExpression idPattern(QStringLiteral("\\A[a-f0-9]{32}\\z"));
    if (!idPattern.match(vaultId).hasMatch()) return fail("invalid_vault_id");
    const QByteArray policy = bindingFor(vault, vaultId);
    if (enroll) {
        QJsonArray grants;
        const auto sites = QJsonDocument::fromJson(config).object();
        for (auto site = sites.constBegin(); site != sites.constEnd(); ++site) {
            const auto data = site.value().toObject();
            const QUrl target(data.value(QStringLiteral("steps")).toArray().first().toObject()
                                  .value(QStringLiteral("url")).toString());
            QJsonObject grant{{QStringLiteral("site"), site.key()},
                              {QStringLiteral("host"), target.host()},
                              {QStringLiteral("port"), target.port(target.scheme() == QLatin1String("https") ? 443 : 80)}};
            if (data.contains(QStringLiteral("entry_ids")))
                grant.insert(QStringLiteral("additional_entry_ids"), data.value(QStringLiteral("entry_ids")));
            grants.append(grant);
        }
        QFile terminal(QStringLiteral("/dev/tty"));
        if (!terminal.open(QIODevice::WriteOnly)) return fail("enrollment_requires_terminal");
        terminal.write("Authorize unattended entry metadata queries and configured logins:\n");
        terminal.write(QJsonDocument(QJsonObject{{QStringLiteral("vault"), vault}, {QStringLiteral("vault_id"), vaultId},
            {QStringLiteral("sites"), grants}, {QStringLiteral("extension_id"), extensionId}}).toJson());
        terminal.flush();
        terminal.close();
        if (create) {
            auto reply = createMasterVault(vault, [&account, &policy](const QString& master) {
                return storeMacPassword(account, policy, master);
            });
            if (reply.value(QStringLiteral("ok")).toBool()) reply.insert(QStringLiteral("status"), QStringLiteral("enrolled"));
            std::puts(QJsonDocument(reply).toJson(QJsonDocument::Compact).constData());
            return reply.value(QStringLiteral("ok")).toBool() ? 0 : 1;
        }
        std::array<char, 16386> input{};
        const bool entered = readpassphrase("KDBX master password: ", input.data(), input.size(), RPP_REQUIRE_TTY) != nullptr;
        const size_t length = std::strlen(input.data());
        QString master = entered && length <= 16384 ? QString::fromUtf8(input.data(), int(length)) : QString();
        const bool valid = master.toUtf8() == QByteArray(input.data(), int(length));
        Botan::secure_scrub_memory(input.data(), input.size());
        if (master.isEmpty() || !valid) {
            wipe(master);
            return fail("enrollment_cancelled");
        }
        ChildSession session(vault, [&master](QString* result, QString*) { *result = master; return true; });
        bool exit = false;
        const bool opened = session.handle({{QStringLiteral("op"), QStringLiteral("unlock")}}, &exit)
                                .value(QStringLiteral("ok")).toBool();
        const bool saved = opened && storeMacPassword(account, policy, master);
        wipe(master);
        if (!opened) return fail("vault_authentication_failed");
        if (!saved) return fail("keychain_enrollment_failed");
        std::puts("{\"ok\":true,\"status\":\"enrolled\"}");
        return 0;
    }
    ChildSession session(vault, [&account, &policy](QString* password, QString* error) {
        return loadMacPassword(account, policy, password, error);
    });
    bool exit = false;
    const auto unlocked = session.handle({{QStringLiteral("op"), QStringLiteral("unlock")}}, &exit);
    if (!unlocked.value(QStringLiteral("ok")).toBool()) {
        const QString error = unlocked.value(QStringLiteral("error")).toString();
        if (error.startsWith(QStringLiteral("keychain "))) return fail("keychain_authorization_required");
        return fail("vault_unlock_failed");
    }
    if (check) return 0;
    return 0;
}
#endif
