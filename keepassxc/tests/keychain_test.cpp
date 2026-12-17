#include "MacKeychain.h"
#include "ChildSession.h"
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <cstdio>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/stat.h>

int main(int argc, char** argv) {
    umask(077);
    const rlimit limit{0, 0};
    setrlimit(RLIMIT_CORE, &limit);
    qInstallMessageHandler([](QtMsgType, const QMessageLogContext&, const QString&) {});
    QCoreApplication app(argc, argv);
    if (argc != 4) return 2;
    SecKeychainSetUserInteractionAllowed(false);
    const QString operation = QString::fromLocal8Bit(argv[1]);
    const QString keychainPath = QString::fromLocal8Bit(argv[2]);
    const QString vault = QFileInfo(QString::fromLocal8Bit(argv[3])).canonicalFilePath();
    if (!QFileInfo(keychainPath).fileName().startsWith(QStringLiteral("isolated.keychain"))
        || !QFileInfo(keychainPath).absolutePath().contains(QStringLiteral("kdbx-keychain-smoke-"))) return 2;
    const QByteArray account = macGrantAccount(vault);
    if (account.isEmpty()) return 2;
    const QByteArray policy = QCryptographicHash::hash(QByteArrayLiteral("synthetic-scope"), QCryptographicHash::Sha256).toHex();
    constexpr char KEYCHAIN_PASSWORD[] = "synthetic-keychain-only";
    SecKeychainRef keychain = nullptr;
    OSStatus status;
    if (operation == QLatin1String("seed")) {
        SecKeychainRef original = nullptr;
        // A real default must already exist; creating this fixture must not select a new default.
        if (SecKeychainCopyDefault(&original) != errSecSuccess) return 2;
        CFRelease(original);
        status = SecKeychainCreate(QFile::encodeName(keychainPath).constData(), sizeof(KEYCHAIN_PASSWORD) - 1,
                                   KEYCHAIN_PASSWORD, false, nullptr, &keychain);
    } else {
        status = SecKeychainOpen(QFile::encodeName(keychainPath).constData(), &keychain);
    }
    QJsonObject reply{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("fixture_failed")},
                      {QStringLiteral("status_code"), int(status)}};
    if (status == errSecSuccess) {
        if (operation == QLatin1String("seed") || operation == QLatin1String("reauthorize")
            || operation == QLatin1String("change-scope") || operation == QLatin1String("unrelated")) {
            const bool unrelated = operation == QLatin1String("unrelated");
            const auto scope = operation == QLatin1String("change-scope") || unrelated ? QByteArray(64, 'b') : policy;
            const auto secret = unrelated ? QStringLiteral("unrelated") : QStringLiteral("synthetic-old-鍵");
            const bool saved = storeMacPassword(account, scope, secret, keychain);
            reply = {{QStringLiteral("ok"), saved}};
        } else if (operation == QLatin1String("delete")) {
            reply = {{QStringLiteral("ok"), SecKeychainDelete(keychain) == errSecSuccess}};
        } else if (operation == QLatin1String("unlock")) {
            reply = {{QStringLiteral("ok"), SecKeychainUnlock(keychain, sizeof(KEYCHAIN_PASSWORD) - 1,
                                                             KEYCHAIN_PASSWORD, true) == errSecSuccess}};
        } else if (operation == QLatin1String("rotate")) {
            reply = changeMacPassword(vault, keychain);
        } else {
            const QByteArray scope = operation == QLatin1String("wrong-scope") ? QByteArray(64, 'b') : policy;
            ChildSession session(vault, [&](QString* password, QString* error) {
                return loadMacPassword(account, scope, password, error, keychain);
            });
            bool exit = false;
            reply = session.handle({{QStringLiteral("op"), QStringLiteral("unlock")}}, &exit);
            if (reply.value(QStringLiteral("ok")).toBool()) {
                // Simulate abrupt process loss after a successful credential read.
                if (operation == QLatin1String("abandon")) ::_exit(73);
                if (operation == QLatin1String("lock-running") && SecKeychainLock(keychain) != errSecSuccess)
                    reply = {{QStringLiteral("ok"), false}};
                else if (const auto error = macKeychainUnavailable(keychain); !error.isEmpty())
                    reply = QJsonObject{{"ok", false}, {"error", error}};
                else
                    reply = session.handle({{QStringLiteral("op"), QStringLiteral("entries")},
                        {QStringLiteral("query"), QStringLiteral("Fixture")}, {QStringLiteral("offset"), 0}}, &exit);
            }
        }
        CFRelease(keychain);
    }
    std::puts(QJsonDocument(reply).toJson(QJsonDocument::Compact).constData());
    return reply.value(QStringLiteral("ok")).toBool() ? 0 : 1;
}
