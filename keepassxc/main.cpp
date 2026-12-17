/*
 * kdbx-ai child executable entry point.
 *
 * Usage: kdbx-ai-child /absolute/path/to/vault.kdbx
 *
 * stdin/stdout are private pipes carrying one UTF-8 JSON object per line.
 * All diagnostic Qt output is discarded, and errors are returned as static
 * JSON objects.  Nothing intentionally writes to stderr.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#include "ChildSession.h"
#include "PasswordChange.h"

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
#include <QApplication>
#else
#include <QCoreApplication>
#endif
#ifdef Q_OS_MACOS
#include "MacKeychain.h"
#endif
#include <QByteArray>
#include <QDir>
#include <QSet>
#include <botan/mem_ops.h>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QString>

#include <csignal>
#include <cstdio>
#include <cstring>

#if defined(Q_OS_UNIX)
#include <sys/resource.h>
#include <sys/stat.h>
#endif

namespace
{
    constexpr int MAX_LINE_BYTES = 1024 * 1024;

    void discardQtMessages(QtMsgType, const QMessageLogContext&, const QString&)
    {
        // Intentionally empty.  In particular, upstream warnings may contain
        // entry metadata or UUIDs and must never reach the child's stderr.
    }

    QJsonObject errorObject(const QString& error)
    {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), error}};
    }

    bool writeResponse(const QJsonObject& response)
    {
        QByteArray bytes = QJsonDocument(response).toJson(QJsonDocument::Compact);
        bytes.append('\n');

        size_t offset = 0;
        while (offset < static_cast<size_t>(bytes.size())) {
            const size_t written =
                std::fwrite(bytes.constData() + offset, 1, static_cast<size_t>(bytes.size()) - offset, stdout);
            if (written == 0) {
                return false;
            }
            offset += written;
        }
        return std::fflush(stdout) == 0;
    }

    // Reads a newline-framed line with a hard size cap.  An overlong line is
    // consumed to its newline and reported via *tooLarge.
    bool readLine(QByteArray* line, bool* tooLarge)
    {
        line->clear();
        *tooLarge = false;

        bool sawBytes = false;
        int c;
        while ((c = std::fgetc(stdin)) != EOF) {
            sawBytes = true;
            if (c == '\n') {
                if (line->endsWith('\r')) {
                    line->chop(1);
                }
                if (*tooLarge) {
                    line->clear();
                }
                return true;
            }
            if (*tooLarge) {
                continue;
            }
            if (line->size() >= MAX_LINE_BYTES) {
                *tooLarge = true;
                line->clear();
                continue;
            }
            line->append(static_cast<char>(c));
        }

        return sawBytes;
    }

    void hardenProcess()
    {
#if defined(Q_OS_UNIX)
        umask(077);

        struct rlimit coreLimit;
        coreLimit.rlim_cur = 0;
        coreLimit.rlim_max = 0;
        setrlimit(RLIMIT_CORE, &coreLimit);
#endif

#ifdef SIGPIPE
        std::signal(SIGPIPE, SIG_IGN);
#endif
    }
} // namespace

int main(int argc, char** argv)
{
    qInstallMessageHandler(discardQtMessages);
    hardenProcess();

#if defined(Q_OS_LINUX)
    // The Linux production service is headless and may run as an independent
    // uid without DISPLAY or WAYLAND_DISPLAY.  Use the offscreen platform by
    // default; an explicit QT_QPA_PLATFORM from the service still wins.
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM")) {
        qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
    }
#endif

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    QApplication app(argc, argv);
    QApplication::setQuitOnLastWindowClosed(false);
#else
    QCoreApplication app(argc, argv);
#if QT_CONFIG(library)
    QCoreApplication::setLibraryPaths({});
#endif
#endif
    QCoreApplication::setApplicationName(QStringLiteral("kdbx-ai-child"));
    QCoreApplication::setApplicationVersion(QStringLiteral(KDBX_AI_VERSION));

    if (argc == 6 && std::strcmp(argv[1], "--owner") == 0) {
        const auto run = [&]() -> QJsonObject {
            const QFileInfo file(QString::fromLocal8Bit(argv[2]));
            const auto action = QString::fromLatin1(argv[3]);
            const auto id = QString::fromLatin1(argv[4]);
            const auto field = QString::fromUtf8(argv[5]);
            const QSet<QString> destructive{"purge", "purge-group", "empty-trash", "delete-history", "clear-history", "remove-totp"};
            const QSet<QString> inputs{"totp", "password", "field", "add-url"};
            if (!file.isAbsolute() || file.isSymLink() || !file.isFile()
                || (!destructive.contains(action) && !inputs.contains(action)))
                return errorObject("invalid_request");
            ChildSession owner(file.canonicalFilePath(), [](QString* password, QString* reason) {
                if (promptVaultValue("Current KDBX master password: ", *password)) return true;
                *reason = "cancelled";
                return false;
            });
            bool exit = false;
            auto opened = owner.handle({{"op", "unlock"}}, &exit);
            if (!opened.value("ok").toBool()) return errorObject("owner_authentication_failed");
            QString value;
            const auto label = destructive.contains(action)
                ? "Type the action name to confirm the destructive operation: " : "Private value: ";
            if (!promptVaultValue(label, value) || (destructive.contains(action) && value != action))
                return errorObject("cancelled");
            const auto result = owner.ownerAction(action, id, value, field);
            Botan::secure_scrub_memory(value.data(), size_t(value.size()) * sizeof(QChar));
            return result;
        };
        const auto reply = run();
        writeResponse(reply);
        return reply.value("ok").toBool() ? 0 : 1;
    }
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf("kdbx-ai-vault %s\n", KDBX_AI_VERSION);
        return 0;
    }
#if defined(Q_OS_MACOS) && !defined(KDBX_AI_ENABLE_TEST_UNLOCK)
    const int macResult = runMacCommand(argc, argv);
    if (macResult >= 0) return macResult;
#endif

#if defined(Q_OS_LINUX) || defined(KDBX_AI_ENABLE_TEST_UNLOCK)
    const int passwordResult = runLinuxPasswordCommand(argc, argv);
    if (passwordResult >= 0) return passwordResult;
#endif

    if (argc != 2) {
        writeResponse(errorObject(QStringLiteral("expected one absolute vault path argument")));
        return 2;
    }

    const QString argumentPath = QString::fromLocal8Bit(argv[1]);
    const QFileInfo pathInfo(argumentPath);
    if (argumentPath.isEmpty() || !pathInfo.isAbsolute()) {
        writeResponse(errorObject(QStringLiteral("vault path must be absolute")));
        return 2;
    }

    const QString vaultPath = QDir::cleanPath(pathInfo.absoluteFilePath());
    ChildSession session(vaultPath);

    QByteArray line;
    bool tooLarge = false;
    while (readLine(&line, &tooLarge)) {
        if (tooLarge) {
            if (!writeResponse(errorObject(QStringLiteral("request too large")))) {
                return 1;
            }
            continue;
        }

        QJsonParseError parseError;
        const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
        line.fill('\0');
        line.clear();

        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            if (!writeResponse(errorObject(QStringLiteral("invalid request")))) {
                return 1;
            }
            continue;
        }

        bool shouldExit = false;
        QJsonObject response;
        try {
            response = session.handle(document.object(), &shouldExit);
        } catch (...) {
            response = errorObject(QStringLiteral("internal error"));
            shouldExit = true;
        }

        if (!writeResponse(response)) {
            return 1;
        }
        if (shouldExit) {
            break;
        }
    }

    return 0;
}
