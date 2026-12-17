#include "ChildSession.h"
#include "VaultCollection.h"
#include <QJsonArray>
#include "MacBroker.h"
#include <QCoreApplication>
#include <QFile>
#include <cstring>
#include <cstdio>
#include <csignal>
#include <sys/resource.h>
#include <sys/stat.h>

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
#if QT_CONFIG(library)
    QCoreApplication::setLibraryPaths({});
#endif
    umask(077);
    rlimit limit{0, 0};
    setrlimit(RLIMIT_CORE, &limit);
    std::signal(SIGPIPE, SIG_IGN);
    if (argc >= 5 && std::strcmp(argv[1], "--chrome-host") == 0)
        return runMacNativeHost(QString::fromLocal8Bit(argv[2]), QString::fromLocal8Bit(argv[3]),
                                QString::fromLocal8Bit(argv[4]));
    if (argc != 4) return 2;
    QFile key(QString::fromLocal8Bit(argv[2]));
    if (!key.open(QIODevice::ReadOnly)) return 2;
    const QString path = QString::fromLocal8Bit(argv[1]);
    VaultCollection vaults(QJsonArray{QJsonObject{{QStringLiteral("id"), QString(32, QLatin1Char('a'))},
        {QStringLiteral("name"), QStringLiteral("Synthetic")}, {QStringLiteral("path"), path}}},
        [](const QString&, const QString&) { return ChildSession::CredentialSource{}; });
    if (vaults.status().value(QStringLiteral("status")).toString() != QLatin1String("ready")) return 1;
    return runMacBroker(vaults, key.read(33), QString::fromLocal8Bit(argv[3]), QString());
}
