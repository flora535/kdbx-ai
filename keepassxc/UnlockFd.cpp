/*
 * kdbx-ai inherited file-descriptor credential source.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#include "UnlockFd.h"

#include <botan/mem_ops.h>

#include <QByteArray>

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

namespace
{
    constexpr int POLL_TIMEOUT_MS = 10 * 1000;
    constexpr int MAX_FD = 1000 * 1000;

    void wipe(QByteArray* data)
    {
        if (data && !data->isEmpty()) {
            Botan::secure_scrub_memory(data->data(), static_cast<size_t>(data->size()));
            data->fill('\0');
            data->clear();
        }
    }

    void wipe(char* data, size_t size)
    {
        if (data && size > 0) {
            Botan::secure_scrub_memory(data, size);
        }
    }

    bool setError(QString* password, QString* error, const char* message)
    {
        if (password) {
            password->fill(QChar(0));
            password->clear();
        }
        if (error) {
            *error = QString::fromLatin1(message);
        }
        return false;
    }

    bool parseDescriptor(const QByteArray& value, int* fd)
    {
        // Reject empty values, signs, whitespace, and anything that is not a
        // plain decimal descriptor number.  QT_NO_CAST_TO_ASCII also keeps
        // this independent of the locale.
        if (value.isEmpty() || value.size() > 10) {
            return false;
        }
        for (const char c : value) {
            if (c < '0' || c > '9') {
                return false;
            }
        }

        bool ok = false;
        const int parsed = value.toInt(&ok);
        if (!ok || parsed <= STDERR_FILENO || parsed >= MAX_FD) {
            return false;
        }

        *fd = parsed;
        return true;
    }

    bool descriptorIsReadableRegular(const struct stat& info)
    {
        // A dedicated credential descriptor is a pipe/socket or a regular
        // file on a private path.  Directories, terminals and arbitrary
        // character devices (for example /dev/zero) are not acceptable.
        return S_ISFIFO(info.st_mode) || S_ISSOCK(info.st_mode) || S_ISREG(info.st_mode);
    }

    struct CloseFd
    {
        int fd;
        ~CloseFd()
        {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    };
} // namespace

bool UnlockFd::readPassword(QString* password, QString* error)
{
    // The environment value is consumed immediately so a second attempt (or a
    // forked diagnostic process) cannot reread the same credential source.
    const QByteArray environment = qgetenv("KDBX_AI_UNLOCK_FD");
    qunsetenv("KDBX_AI_UNLOCK_FD");

    if (environment.isNull()) {
        return setError(password, error, UNAVAILABLE);
    }

    int fd = -1;
    if (!parseDescriptor(environment, &fd)) {
        return setError(password, error, INVALID);
    }

    // From here on the descriptor is owned by this call and is closed exactly
    // once, including every early rejection path below.
    const CloseFd closeFd{fd};

    struct stat info;
    if (::fstat(fd, &info) != 0 || !descriptorIsReadableRegular(info)) {
        return setError(password, error, INVALID);
    }

    // A descriptor with only O_WRONLY semantics is not a credential source.
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) == O_WRONLY) {
        return setError(password, error, INVALID);
    }

    QByteArray payload;
    payload.reserve(MAX_BYTES + 1);
    bool failed = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(POLL_TIMEOUT_MS);

    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            failed = true;
            break;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int timeout = remaining > POLL_TIMEOUT_MS ? POLL_TIMEOUT_MS : static_cast<int>(remaining);

        struct pollfd pending;
        pending.fd = fd;
        pending.events = POLLIN;
        pending.revents = 0;

        int ready = ::poll(&pending, 1, timeout);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready <= 0 || (pending.revents & (POLLERR | POLLNVAL))) {
            failed = true;
            break;
        }

        char buffer[512];
        ssize_t count = ::read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) {
            wipe(buffer, sizeof(buffer));
            continue;
        }
        if (count < 0) {
            wipe(buffer, sizeof(buffer));
            failed = true;
            break;
        }
        if (count == 0) {
            wipe(buffer, sizeof(buffer));
            break;
        }

        if (payload.size() + static_cast<int>(count) > MAX_BYTES) {
            wipe(buffer, sizeof(buffer));
            failed = true;
            break;
        }
        payload.append(buffer, static_cast<int>(count));
        wipe(buffer, sizeof(buffer));
    }

    // Consume the descriptor exactly once, including on every failure path.
    // closeFd owns it; no explicit close is needed here.

    if (failed) {
        wipe(&payload);
        return setError(password, error, INVALID);
    }

    // Optional single line terminator, not part of the secret.
    if (payload.endsWith("\r\n")) {
        payload.chop(2);
    } else if (payload.endsWith('\n')) {
        payload.chop(1);
    }

    if (payload.isEmpty()) {
        wipe(&payload);
        if (password) {
            password->clear();
        }
        if (error) {
            error->clear();
        }
        return true;
    }

    if (payload.contains('\0')) {
        wipe(&payload);
        return setError(password, error, INVALID);
    }

    const QString candidate = QString::fromUtf8(payload);
    if (candidate.toUtf8() != payload) {
        // Invalid UTF-8 would otherwise be silently replaced with U+FFFD and
        // turn a malformed credential into a wrong-password attempt.
        wipe(&payload);
        return setError(password, error, INVALID);
    }

    wipe(&payload);
    if (password) {
        *password = candidate;
    }
    if (error) {
        error->clear();
    }
    return true;
}
