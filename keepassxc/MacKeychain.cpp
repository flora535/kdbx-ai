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
    const bool create = enroll && argc == 6 && std::strcmp(argv[5], "--create") == 0;
    const bool serve = argc > 1 && std::strcmp(argv[1], "--mac-serve") == 0;
    const bool check = argc > 1 && std::strcmp(argv[1], "--mac-check") == 0;
    const bool passwd = argc > 1 && std::strcmp(argv[1], "--mac-passwd") == 0;
    if (!enroll && !serve && !check && !passwd) return -1;
    if (argc != (passwd ? 3 : (create ? 6 : 5)) || getuid() == 0) return fail("invalid_arguments");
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
    QByteArray pairKey;
    if (!readFile(QString::fromLocal8Bit(argv[3]), pairKey, 32) || pairKey.size() != 32)
        return fail("invalid_configuration");
    const QFileInfo keyInfo(QString::fromLocal8Bit(argv[3]));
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
    auto bindingFor = [pairKey, identity](const QString& selectedVault, const QString& selectedId) {
        const QJsonObject binding{{QStringLiteral("vault"), selectedVault}, {QStringLiteral("vault_id"), selectedId},
            {"policy", "selected-tab-exact-host-v1"},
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
        return runMacBroker(vaults, pairKey, extensionId, QString::fromLocal8Bit(argv[4]));
    }
    const QByteArray account = macGrantAccount(vault);
    if (account.isEmpty()) return fail("keychain_authorization_required");
    const QString vaultId = QString::fromLocal8Bit(argv[4]);
    static const QRegularExpression idPattern(QStringLiteral("\\A[a-f0-9]{32}\\z"));
    if (!idPattern.match(vaultId).hasMatch()) return fail("invalid_vault_id");
    const QByteArray policy = bindingFor(vault, vaultId);
    if (enroll) {
        QFile terminal(QStringLiteral("/dev/tty"));
        if (!terminal.open(QIODevice::WriteOnly)) return fail("enrollment_requires_terminal");
        terminal.write("Authorize background entry searches and form filling on hosts matching each vault entry.\n");
        terminal.write(QJsonDocument(QJsonObject{{QStringLiteral("vault"), vault}, {QStringLiteral("vault_id"), vaultId},
            {QStringLiteral("extension_id"), extensionId}}).toJson());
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
        if (error == "keychain_locked") return fail("keychain_locked");
        if (error == "keychain_unavailable") return fail("keychain_unavailable");
        if (error.startsWith(QStringLiteral("keychain "))) return fail("keychain_authorization_required");
        return fail("vault_unlock_failed");
    }
    if (check) return 0;
    return 0;
}
#endif
