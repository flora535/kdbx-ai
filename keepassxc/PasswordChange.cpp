#include "PasswordChange.h"
#include "core/Database.h"
#include "core/Group.h"
#include "crypto/CryptoHash.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"
#include <botan/mem_ops.h>
#include <QCryptographicHash>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QLockFile>
#include <QSaveFile>
#include <QTemporaryFile>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <array>
#include <algorithm>
#include <csignal>
#include <cerrno>

namespace {
void wipe(QString& text) {
    Botan::secure_scrub_memory(text.data(), size_t(text.size()) * sizeof(QChar));
    text.clear();
}

struct Password {
    QString text;
    ~Password() { wipe(text); }
};

volatile sig_atomic_t interrupted = 0;
void interruptPrompt(int) { interrupted = 1; }

bool readHidden(int terminal, const char* label, std::array<char, 16386>& buffer) {
    termios saved{};
    if (::tcgetattr(terminal, &saved)) return false;
    termios hidden = saved;
    hidden.c_lflag &= ~(ECHO | ECHONL | ICANON);
    hidden.c_lflag |= ISIG;
    hidden.c_cc[VMIN] = 1;
    hidden.c_cc[VTIME] = 0;
    const int promptSignals[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP};
    std::array<struct sigaction, 5> previous{};
    struct sigaction action{};
    action.sa_handler = interruptPrompt;
    sigemptyset(&action.sa_mask);
    sigset_t blocked, oldMask;
    sigemptyset(&blocked);
    for (int number : promptSignals) sigaddset(&blocked, number);
    if (::sigprocmask(SIG_BLOCK, &blocked, &oldMask)) return false;
    interrupted = 0;
    int installed = 0;
    for (; installed < 5; ++installed)
        if (::sigaction(promptSignals[installed], &action, &previous[installed])) break;
    bool valid = installed == 5 && ::tcsetattr(terminal, TCSAFLUSH, &hidden) == 0;
    if (valid) valid = ::write(terminal, label, std::strlen(label)) == ssize_t(std::strlen(label));
    ::sigprocmask(SIG_SETMASK, &oldMask, nullptr);
    size_t length = 0;
    bool complete = false, overflow = false;
    while (valid && !interrupted) {
        pollfd pending{terminal, POLLIN, 0};
        const int ready = ::poll(&pending, 1, 100);
        if (ready == 0) continue;
        if (ready < 0) break;
        char byte = 0;
        if (::read(terminal, &byte, 1) != 1) break;
        if (byte == '\n' || byte == '\r') { complete = true; break; }
        if (byte == 4) break;
        if (byte == 21 && !overflow) { buffer.fill(0); length = 0; continue; }
        if ((byte == 8 || byte == 127) && !overflow) {
            if (length) {
                --length;
                while (length && (static_cast<unsigned char>(buffer[length]) & 0xc0) == 0x80) --length;
                std::fill(buffer.begin() + length, buffer.end(), 0);
            }
            continue;
        }
        // Drain an overlong line with echo still disabled; never accept a truncated password.
        if (!byte || length >= buffer.size() - 1) overflow = true;
        if (overflow) continue;
        buffer[length++] = byte;
    }
    ::sigprocmask(SIG_BLOCK, &blocked, nullptr);
    const bool restored = ::tcsetattr(terminal, TCSAFLUSH, &saved) == 0;
    const bool newline = ::write(terminal, "\n", 1) == 1;
    for (int i = 0; i < installed; ++i) ::sigaction(promptSignals[i], &previous[i], nullptr);
    ::sigprocmask(SIG_SETMASK, &oldMask, nullptr);
    return valid && complete && !overflow && restored && newline && !interrupted;
}

bool prompt(const char* label, QString& result) {
    const int terminal = ::open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (terminal < 0) return false;
    const bool isTerminal = ::isatty(terminal);
    if (!isTerminal) { ::close(terminal); return false; }
    std::array<char, 16386> buffer{};
    const char* input = readHidden(terminal, label, buffer) ? buffer.data() : nullptr;
    ::close(terminal);
    const size_t length = input ? std::strlen(input) : 0;
    bool valid = input && length > 0 && length <= 16384;
    if (valid) {
        result = QString::fromUtf8(input, int(length));
        valid = result.toUtf8() == QByteArray(input, int(length)) && !result.contains(QChar(0));
    }
    Botan::secure_scrub_memory(buffer.data(), buffer.size());
    if (!valid) wipe(result);
    return valid;
}

QSharedPointer<CompositeKey> keyFor(const QString& password) {
    QByteArray utf8 = password.toUtf8();
    QByteArray digest = CryptoHash::hash(utf8, CryptoHash::Sha256);
    Botan::secure_scrub_memory(utf8.data(), size_t(utf8.size()));
    auto part = QSharedPointer<PasswordKey>::create();
    part->setRawKey(digest);
    Botan::secure_scrub_memory(digest.data(), size_t(digest.size()));
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(part);
    return key;
}

bool openFile(QFile& file, struct stat* info) {
    const int fd = ::open(QFile::encodeName(file.fileName()).constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    if (::fstat(fd, info) || !S_ISREG(info->st_mode) || (info->st_mode & 0022)
        || (getuid() != 0 && info->st_uid != getuid())
        || !file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    return true;
}

QByteArray digestFile(const QString& path) {
    QFile file(path);
    struct stat info{};
    if (!openFile(file, &info)) return {};
    QCryptographicHash hash(QCryptographicHash::Sha256);
    return hash.addData(&file) ? hash.result() : QByteArray();
}

bool copyFile(QFile& source, QFile& destination) {
    while (!source.atEnd()) {
        const QByteArray bytes = source.read(64 * 1024);
        if (source.error() != QFile::NoError || bytes.isEmpty() || destination.write(bytes) != bytes.size()) return false;
    }
    return source.error() == QFile::NoError && destination.flush() && ::fsync(destination.handle()) == 0;
}

bool syncDirectory(const QString& path) {
    const int fd = ::open(QFile::encodeName(QFileInfo(path).absolutePath()).constData(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool synced = ::fsync(fd) == 0;
    ::close(fd);
    return synced;
}
}

QJsonObject createMasterVault(const QString& path, const CredentialWriter& saveCredential) {
    bool created = false;
    const auto failure = [&](const char* error) {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromLatin1(error)},
                           {QStringLiteral("vault_created"), created}};
    };
    const QFileInfo selected(path);
    const QString parent = selected.absolutePath();
    struct stat directory{};
    if (!selected.isAbsolute() || selected.isSymLink()
        || QFileInfo(parent).canonicalFilePath() != parent
        || ::stat(QFile::encodeName(parent).constData(), &directory) || !S_ISDIR(directory.st_mode)
        || directory.st_uid != getuid() || (directory.st_mode & 0022)) return failure("unsafe_vault");
    if (selected.exists()) return failure("vault_already_exists");
    QLockFile lock(path + QStringLiteral(".kdbx-ai.lock"));
    lock.setStaleLockTime(5 * 60 * 1000);
    if (!lock.tryLock(0)) return failure("writer_lock_unavailable");
    Password next, confirmed;
    if (!prompt("New KDBX master password: ", next.text)
        || !prompt("Confirm new KDBX master password: ", confirmed.text)) return failure("vault_creation_cancelled");
    if (next.text != confirmed.text) return failure("password_confirmation_mismatch");
    wipe(confirmed.text);
    Database database;
    if (!database.setKey(keyFor(next.text))) return failure("key_derivation_failed");
    database.rootGroup()->setName(QStringLiteral("KDBX AI"));
    QTemporaryFile staged(parent + QStringLiteral("/.kdbx-ai-create-XXXXXX"));
    KeePass2Writer writer;
    if (!staged.open() || !staged.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        || !writer.writeDatabase(&staged, &database) || writer.hasError()
        || !staged.flush() || ::fsync(staged.handle())) return failure("vault_save_failed");
    Database verified;
    QString error;
    if (!verified.open(staged.fileName(), keyFor(next.text), &error)) return failure("vault_verification_failed");
    // Atomic no-replace publication also protects a file created while the password was entered.
    if (::link(QFile::encodeName(staged.fileName()).constData(), QFile::encodeName(path).constData()))
        return failure(errno == EEXIST ? "vault_already_exists" : "vault_save_failed");
    created = true;
    if (!syncDirectory(path)) return failure("vault_sync_failed");
    if (saveCredential && !saveCredential(next.text)) return failure("credential_update_failed");
    return {{QStringLiteral("ok"), true}, {QStringLiteral("status"), QStringLiteral("vault_created")},
            {QStringLiteral("vault_created"), true}, {QStringLiteral("credential_updated"), bool(saveCredential)}};
}

QJsonObject changeMasterPassword(const QString& path, const CredentialWriter& saveCredential) {
    QString backupPath;
    bool changed = false;
    const auto failure = [&](const char* error) {
        QJsonObject reply{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromLatin1(error)},
                          {QStringLiteral("password_changed"), changed}};
        if (!backupPath.isEmpty()) reply.insert(QStringLiteral("backup"), backupPath);
        return reply;
    };
    const QFileInfo selected(path);
    if (!selected.isAbsolute() || selected.isSymLink()) return failure("unsafe_vault");
    const QString vault = selected.canonicalFilePath();
    QFile original(vault);
    struct stat info{};
    if (vault.isEmpty() || !openFile(original, &info)) return failure("unsafe_vault");
    QLockFile lock(vault + QStringLiteral(".kdbx-ai.lock"));
    lock.setStaleLockTime(5 * 60 * 1000);
    if (!lock.tryLock(0)) return failure("writer_lock_unavailable");
    const QByteArray before = digestFile(vault);
    if (before.size() != 32) return failure("vault_unreadable");

    Password oldPassword;
    if (!prompt("Current KDBX master password: ", oldPassword.text)) return failure("password_change_cancelled");
    Database database;
    QString error;
    if (!database.open(vault, keyFor(oldPassword.text), &error)) {
        const auto mismatch4 = QCoreApplication::translate("Kdbx4Reader", "(HMAC mismatch)");
        const auto mismatch3 = QCoreApplication::translate("Kdbx3Reader",
            "Invalid credentials were provided, please try again.\n"
            "If this reoccurs, then your database file may be corrupt.");
        return failure(error.endsWith(mismatch4) || error.endsWith(mismatch3)
                       ? "vault_authentication_failed" : "vault_open_failed");
    }
    wipe(oldPassword.text);
    Password next, confirmed;
    if (!prompt("New KDBX master password: ", next.text)
        || !prompt("Confirm new KDBX master password: ", confirmed.text)) return failure("password_change_cancelled");
    if (next.text != confirmed.text) return failure("password_confirmation_mismatch");
    wipe(confirmed.text);
    if (digestFile(vault) != before) return failure("vault_changed");

    QTemporaryFile backup(vault + QStringLiteral(".before-passwd-XXXXXX.kdbx"));
    if (!backup.open() || !backup.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        || !original.seek(0) || !copyFile(original, backup)
        || digestFile(backup.fileName()) != before || !syncDirectory(vault)) return failure("backup_failed");
    backup.setAutoRemove(false);
    backupPath = backup.fileName();

    // Use the pinned KeePassXC key transformation and KDBX writer, as db-edit does.
    if (!database.setKey(keyFor(next.text))) return failure("key_derivation_failed");
    QTemporaryFile staged(vault + QStringLiteral(".passwd-XXXXXX"));
    KeePass2Writer writer;
    if (!staged.open() || !staged.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        || !writer.writeDatabase(&staged, &database) || writer.hasError()
        || !staged.flush() || ::fsync(staged.handle())) return failure("vault_save_failed");
    Database verified;
    if (!verified.open(staged.fileName(), keyFor(next.text), &error)) return failure("vault_verification_failed");
    const QByteArray saved = digestFile(staged.fileName());
    if (saved.size() != 32) return failure("vault_verification_failed");
    // Root maintains ownership for the transient systemd service; permissions remain private.
    if ((getuid() == 0 && ::fchown(staged.handle(), info.st_uid, info.st_gid))
        || ::fsync(staged.handle())) return failure("vault_save_failed");
    if (digestFile(vault) != before) return failure("vault_changed");
    if (::rename(QFile::encodeName(staged.fileName()).constData(), QFile::encodeName(vault).constData()))
        return failure("vault_save_failed");
    staged.setAutoRemove(false);
    changed = true;
    if (!syncDirectory(vault)) return failure("vault_sync_failed");
    Database committed;
    if (digestFile(vault) != saved || !committed.open(vault, keyFor(next.text), &error))
        return failure("vault_verification_failed");
    if (saveCredential && !saveCredential(next.text)) return failure("credential_update_failed");
    return {{QStringLiteral("ok"), true}, {QStringLiteral("status"), QStringLiteral("password_changed")},
            {QStringLiteral("password_changed"), true}, {QStringLiteral("backup"), backupPath},
            {QStringLiteral("credential_updated"), bool(saveCredential)}};
}

int runLinuxPasswordCommand(int argc, char** argv) {
    if (argc < 2 || std::strcmp(argv[1], "--passwd")) return -1;
    QJsonObject reply{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_arguments")}};
    if (argc == 3 || argc == 4) {
        CredentialWriter save;
        bool valid = true;
        if (argc == 4) {
            const QString master = QString::fromLocal8Bit(argv[3]);
            QFile current(master);
            struct stat info{};
            struct stat parent{};
            valid = getuid() == 0 && QFileInfo(master).isAbsolute() && openFile(current, &info)
                && info.st_uid == 0 && (info.st_mode & 0077) == 0
                && !::stat(QFile::encodeName(QFileInfo(master).absolutePath()).constData(), &parent)
                && S_ISDIR(parent.st_mode) && parent.st_uid == 0 && (parent.st_mode & 0022) == 0;
            if (valid) save = [master](const QString& password) {
                QSaveFile target(master);
                QByteArray bytes = password.toUtf8();
                bool ok = target.open(QIODevice::WriteOnly) && target.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
                    && target.write(bytes) == bytes.size() && target.flush()
                    && ::fsync(target.handle()) == 0 && target.commit();
                QFile checked(master);
                struct stat stored{};
                ok = ok && syncDirectory(master) && openFile(checked, &stored)
                    && stored.st_uid == 0 && (stored.st_mode & 0077) == 0;
                QByteArray readback = ok ? checked.read(16385) : QByteArray();
                ok = ok && checked.error() == QFile::NoError && readback == bytes;
                Botan::secure_scrub_memory(readback.data(), size_t(readback.size()));
                Botan::secure_scrub_memory(bytes.data(), size_t(bytes.size()));
                return ok;
            };
        }
        reply = valid ? changeMasterPassword(QString::fromLocal8Bit(argv[2]), save)
                      : QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("unsafe_credential")}};
    }
    std::puts(QJsonDocument(reply).toJson(QJsonDocument::Compact).constData());
    return reply.value(QStringLiteral("ok")).toBool() ? 0 : 1;
}
