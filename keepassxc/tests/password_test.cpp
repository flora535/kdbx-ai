#include "PasswordChange.h"
#include <QCoreApplication>
#include <QJsonDocument>
#include <cstdio>
#include <cstring>
#include <sys/resource.h>
#include <sys/stat.h>

int main(int argc, char** argv) {
    umask(077);
    const rlimit limit{0, 0};
    setrlimit(RLIMIT_CORE, &limit);
    qInstallMessageHandler([](QtMsgType, const QMessageLogContext&, const QString&) {});
    QCoreApplication app(argc, argv);
    if (argc != 2 && argc != 3) return 2;
    CredentialWriter save;
    if (argc == 3 && !std::strcmp(argv[2], "fail-credential")) save = [](const QString&) { return false; };
    const auto reply = argc == 3 && !std::strcmp(argv[2], "create")
        ? createMasterVault(QString::fromLocal8Bit(argv[1]))
        : changeMasterPassword(QString::fromLocal8Bit(argv[1]), save);
    std::puts(QJsonDocument(reply).toJson(QJsonDocument::Compact).constData());
    return reply.value(QStringLiteral("ok")).toBool() ? 0 : 1;
}
