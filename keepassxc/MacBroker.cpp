/*
 * kdbx-ai native macOS broker.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 *
 * Each registered vault has its own native unlock session. This broker only
 * exposes metadata, login results and a paired Chrome bridge.  It never sends
 * credentials, TOTP values, raw child errors or pairing material to stdout or
 * the public request socket.
 */

#include "MacBroker.h"
#include "VaultCollection.h"

#include "ChildSession.h"

#if defined(Q_OS_MACOS)

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QUrl>
#include <QVector>

#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <libproc.h>
#include <sys/proc_info.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <memory>
#include <poll.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#ifndef SOL_LOCAL
#define SOL_LOCAL 0
#endif

namespace
{
    constexpr int MAX_MESSAGE = 128 * 1024;
    constexpr int CLIENT_TIMEOUT_MS = 3000;
    constexpr int CHROME_ACCEPT_MS = 10000;
    constexpr int CHROME_HANDSHAKE_MS = 3000;
    constexpr int CHROME_READY_MS = 5000;
    constexpr int CHROME_IO_MS = 60000;
    constexpr int RELOAD_PREPARE_MS = 10000;
    constexpr int RELOAD_COMMIT_MS = 10000;
    constexpr int RELOAD_VERSION_MS = 10000;
    constexpr int OTP_DEADLINE_MS = 35000;

    const QByteArray CHROME_PATH =
        QByteArrayLiteral("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
    // SecRequirementCreateWithString expects the requirement body without the
    // codesign(1) leading "=".  peer.py's codesign string adds that marker.
    const char* const CHROME_REQUIREMENT =
        "anchor apple generic and identifier \"com.google.Chrome\" and "
        "certificate leaf[subject.OU] = \"EQHXZ8M8AV\"";

    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    volatile sig_atomic_t g_stop = 0;

    void onStopSignal(int)
    {
        g_stop = 1;
    }

    struct BrokerFailure {
        QString code;
        // Optional, enum-checked failure classification owned by the browser
        // extension.  Never carries raw page text.
        QString siteReason;
    };

    [[noreturn]] void fail(const char* code, const QString& siteReason = QString())
    {
        throw BrokerFailure{QString::fromLatin1(code), siteReason};
    }

    struct ChromeFailure {
        QString code;
    };

    [[noreturn]] void chromeFail(const char* code)
    {
        throw ChromeFailure{QString::fromLatin1(code)};
    }

    int remainingMs(TimePoint deadline)
    {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        return left <= 0 ? 0 : static_cast<int>(left);
    }

    void sleepMs(int ms)
    {
        if (ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        }
    }

    QByteArray jsonLine(const QJsonObject& object)
    {
        QByteArray line = QJsonDocument(object).toJson(QJsonDocument::Compact);
        line.append('\n');
        return line;
    }

    bool writeAll(int fd, const QByteArray& bytes)
    {
        int offset = 0;
        while (offset < bytes.size()) {
            const ssize_t written = ::write(fd, bytes.constData() + offset, static_cast<size_t>(bytes.size() - offset));
            if (written > 0) {
                offset += written;
                continue;
            }
            if (written < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        return true;
    }

    bool sendAll(int fd, const QByteArray& bytes, int timeoutMs)
    {
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
        int offset = 0;
        while (offset < bytes.size()) {
            struct pollfd pfd = {fd, POLLOUT, 0};
            const int wait = std::min(remainingMs(deadline), 250);
            if (wait <= 0) {
                return false;
            }
            const int ready = ::poll(&pfd, 1, wait);
            if (ready < 0) {
                if (errno == EINTR) {
                    if (g_stop) {
                        return false;
                    }
                    continue;
                }
                return false;
            }
            if (ready == 0) {
                if (g_stop) {
                    return false;
                }
                continue;
            }
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                return false;
            }
            const ssize_t written =
                ::send(fd, bytes.constData() + offset, static_cast<size_t>(bytes.size() - offset), 0);
            if (written > 0) {
                offset += written;
                continue;
            }
            if (written < 0 && errno == EINTR) {
                continue;
            }
            if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                continue;
            }
            return false;
        }
        return true;
    }

    enum class LineStatus { Ok, Timeout, Closed, TooLarge };

    class LineReader
    {
    public:
        explicit LineReader(int fd)
            : m_fd(fd)
        {
        }

        LineStatus read(int maxBytes, int timeoutMs, QByteArray* line)
        {
            const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
            for (;;) {
                const int newline = m_buffer.indexOf('\n');
                if (newline >= 0) {
                    if (newline > maxBytes) {
                        m_buffer.clear();
                        return LineStatus::TooLarge;
                    }
                    *line = m_buffer.left(newline);
                    m_buffer.remove(0, newline + 1);
                    return LineStatus::Ok;
                }
                if (m_buffer.size() > maxBytes) {
                    m_buffer.clear();
                    return LineStatus::TooLarge;
                }

                const int wait = std::min(remainingMs(deadline), 250);
                if (wait <= 0) {
                    return LineStatus::Timeout;
                }
                struct pollfd pfd = {m_fd, POLLIN, 0};
                const int ready = ::poll(&pfd, 1, wait);
                if (ready < 0) {
                    if (errno == EINTR) {
                        if (g_stop) {
                            return LineStatus::Timeout;
                        }
                        continue;
                    }
                    return LineStatus::Closed;
                }
                if (ready == 0) {
                    if (g_stop) {
                        return LineStatus::Timeout;
                    }
                    continue;
                }
                if (pfd.revents & (POLLERR | POLLNVAL)) {
                    return LineStatus::Closed;
                }
                if (pfd.revents & POLLIN) {
                    char chunk[8192];
                    const ssize_t got = ::read(m_fd, chunk, sizeof(chunk));
                    if (got > 0) {
                        m_buffer.append(chunk, static_cast<int>(got));
                        continue;
                    }
                    if (got == 0) {
                        return LineStatus::Closed;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        continue;
                    }
                    return LineStatus::Closed;
                }
                if (pfd.revents & POLLHUP) {
                    return LineStatus::Closed;
                }
            }
        }

    private:
        int m_fd;
        QByteArray m_buffer;
    };

    void setCloseOnExec(int fd)
    {
        const int flags = ::fcntl(fd, F_GETFD);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }

    void setNonBlocking(int fd)
    {
        const int flags = ::fcntl(fd, F_GETFL);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
        setCloseOnExec(fd);
        const int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }

    bool sameUid(int fd)
    {
        uid_t uid = 0;
        gid_t gid = 0;
        return ::getpeereid(fd, &uid, &gid) == 0 && uid == ::getuid();
    }

    class UnixListener
    {
    public:
        ~UnixListener()
        {
            if (m_fd >= 0) {
                ::close(m_fd);
            }
            if (!m_path.isEmpty()) {
                ::unlink(m_path.toUtf8().constData());
            }
        }

        bool open(const QString& path)
        {
            const QByteArray native = path.toUtf8();
            struct sockaddr_un address;
            std::memset(&address, 0, sizeof(address));
            if (native.size() <= 0 || static_cast<size_t>(native.size()) >= sizeof(address.sun_path)) {
                return false;
            }
            ::unlink(native.constData());
            m_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            if (m_fd < 0) {
                return false;
            }
            setNonBlocking(m_fd);
            address.sun_family = AF_UNIX;
            std::memcpy(address.sun_path, native.constData(), static_cast<size_t>(native.size()));
            if (::bind(m_fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) != 0
                || ::chmod(native.constData(), 0600) != 0 || ::listen(m_fd, 4) != 0) {
                ::close(m_fd);
                m_fd = -1;
                ::unlink(native.constData());
                return false;
            }
            m_path = path;
            return true;
        }

        int acceptWithTimeout(int timeoutMs)
        {
            const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
            for (;;) {
                const int wait = std::min(remainingMs(deadline), 250);
                if (wait <= 0) {
                    return -1;
                }
                struct pollfd pfd = {m_fd, POLLIN, 0};
                const int ready = ::poll(&pfd, 1, wait);
                if (ready < 0) {
                    if (errno == EINTR) {
                        if (g_stop) {
                            return -1;
                        }
                        continue;
                    }
                    return -1;
                }
                if (ready == 0) {
                    if (g_stop) {
                        return -1;
                    }
                    continue;
                }
                if (!(pfd.revents & POLLIN)) {
                    return -1;
                }
                const int client = ::accept(m_fd, nullptr, nullptr);
                if (client >= 0) {
                    setNonBlocking(client);
                    return client;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    continue;
                }
                return -1;
            }
        }

    private:
        int m_fd = -1;
        QString m_path;
    };

    class ActiveLock
    {
    public:
        ~ActiveLock()
        {
            if (m_fd >= 0) {
                ::close(m_fd);
            }
        }

        bool acquire(const QString& path)
        {
            const QByteArray native = path.toUtf8();
            m_fd = ::open(native.constData(), O_CREAT | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (m_fd < 0) {
                return false;
            }
            struct stat info;
            if (::fstat(m_fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::getuid()) {
                return false;
            }
            ::fchmod(m_fd, 0600);
            return ::flock(m_fd, LOCK_EX | LOCK_NB) == 0;
        }

    private:
        int m_fd = -1;
    };

    QString runtimeDirectory()
    {
        const QString directory = QStringLiteral("/tmp/kdbx-ai-%1").arg(static_cast<qlonglong>(::getuid()));
        const QByteArray native = directory.toUtf8();
        if (::mkdir(native.constData(), 0700) != 0 && errno != EEXIST) {
            fail("unsafe_runtime_directory");
        }
        struct stat info;
        if (::lstat(native.constData(), &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != ::getuid()
            || (info.st_mode & 077) != 0) {
            fail("unsafe_runtime_directory");
        }
        return directory;
    }

    class EventLog
    {
    public:
        ~EventLog()
        {
            if (m_fd >= 0) {
                ::close(m_fd);
            }
        }

        bool open(const QString& path)
        {
            if (path.isEmpty()) {
                return true;
            }
            const QFileInfo info(path);
            QDir().mkpath(info.absolutePath());
            const QByteArray native = path.toUtf8();
            m_fd = ::open(native.constData(), O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (m_fd < 0) {
                return false;
            }
            struct stat statInfo;
            if (::fstat(m_fd, &statInfo) != 0 || !S_ISREG(statInfo.st_mode)) {
                return false;
            }
            ::fchmod(m_fd, 0600);
            return true;
        }

        void event(const QString& operation, const QString& outcome, TimePoint started)
        {
            if (m_fd < 0) {
                return;
            }
            QJsonObject entry{
                {QStringLiteral("time"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
                {QStringLiteral("operation"), operation},
                {QStringLiteral("outcome"), outcome},
                {QStringLiteral("duration_ms"),
                 static_cast<double>(qRound64(std::chrono::duration<double, std::milli>(Clock::now() - started).count()))},
            };
            writeAll(m_fd, jsonLine(entry));
        }

    private:
        int m_fd = -1;
    };

    class SignalGuard
    {
    public:
        SignalGuard()
        {
            struct sigaction action;
            std::memset(&action, 0, sizeof(action));
            action.sa_handler = onStopSignal;
            sigemptyset(&action.sa_mask);
            action.sa_flags = 0;
            m_intSet = ::sigaction(SIGINT, &action, &m_oldInt) == 0;
            m_termSet = ::sigaction(SIGTERM, &action, &m_oldTerm) == 0;
        }

        ~SignalGuard()
        {
            if (m_intSet) {
                ::sigaction(SIGINT, &m_oldInt, nullptr);
            }
            if (m_termSet) {
                ::sigaction(SIGTERM, &m_oldTerm, nullptr);
            }
        }

    private:
        struct sigaction m_oldInt;
        struct sigaction m_oldTerm;
        bool m_intSet = false;
        bool m_termSet = false;
    };

    QByteArray randomBytes(int size)
    {
        QByteArray bytes(size, '\0');
        if (SecRandomCopyBytes(kSecRandomDefault, static_cast<size_t>(size),
                               reinterpret_cast<uint8_t*>(bytes.data()))
            != errSecSuccess) {
            arc4random_buf(bytes.data(), static_cast<size_t>(size));
        }
        return bytes;
    }

    QByteArray randomHex(int bytes)
    {
        return randomBytes(bytes).toHex();
    }

    QByteArray bridgeProof(const QByteArray& key, const QByteArray& nonce)
    {
        QByteArray data = QByteArrayLiteral("kdbx-ai chrome bridge v1:");
        data.append(nonce);
        unsigned char mac[CC_SHA256_DIGEST_LENGTH];
        CCHmac(kCCHmacAlgSHA256, key.constData(), static_cast<size_t>(key.size()), data.constData(),
               static_cast<size_t>(data.size()), mac);
        return QByteArray(reinterpret_cast<const char*>(mac), CC_SHA256_DIGEST_LENGTH).toHex();
    }

    bool constantTimeEqual(const QByteArray& left, const QByteArray& right)
    {
        if (left.size() != right.size()) {
            return false;
        }
        unsigned char difference = 0;
        for (int index = 0; index < left.size(); ++index) {
            difference |= static_cast<unsigned char>(left[index] ^ right[index]);
        }
        return difference == 0;
    }

    bool signedChromeParent(pid_t peer)
    {
        struct proc_bsdinfo processInfo;
        std::memset(&processInfo, 0, sizeof(processInfo));
        const int infoSize =
            ::proc_pidinfo(peer, PROC_PIDTBSDINFO, 0, &processInfo, static_cast<int>(sizeof(processInfo)));
        if (infoSize != static_cast<int>(sizeof(processInfo))) {
            return false;
        }
        const pid_t parent = static_cast<pid_t>(processInfo.pbi_ppid);
        if (parent <= 0) {
            return false;
        }
        char path[PROC_PIDPATHINFO_MAXSIZE];
        std::memset(path, 0, sizeof(path));
        const int pathSize = ::proc_pidpath(parent, path, sizeof(path));
        if (pathSize <= 0 || QByteArray(path, pathSize) != CHROME_PATH) {
            return false;
        }

        bool trusted = false;
        CFStringRef requirementText =
            CFStringCreateWithCString(kCFAllocatorDefault, CHROME_REQUIREMENT, kCFStringEncodingUTF8);
        SecRequirementRef requirement = nullptr;
        if (requirementText
            && SecRequirementCreateWithString(requirementText, kSecCSDefaultFlags, &requirement) == errSecSuccess) {
            CFMutableDictionaryRef attributes = CFDictionaryCreateMutable(
                kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            CFNumberRef parentPid =
                CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &parent);
            if (attributes && parentPid) {
                CFDictionaryAddValue(attributes, kSecGuestAttributePid, parentPid);
                SecCodeRef code = nullptr;
                if (SecCodeCopyGuestWithAttributes(nullptr, attributes, kSecCSDefaultFlags, &code) == errSecSuccess
                    && code) {
                    trusted = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
                    CFRelease(code);
                }
            }
            if (parentPid) {
                CFRelease(parentPid);
            }
            if (attributes) {
                CFRelease(attributes);
            }
        }
        if (requirement) {
            CFRelease(requirement);
        }
        if (requirementText) {
            CFRelease(requirementText);
        }
        return trusted;
    }

    bool nativeExecutablePath(pid_t pid, QByteArray* pathOut)
    {
        char path[PROC_PIDPATHINFO_MAXSIZE];
        std::memset(path, 0, sizeof(path));
        const int size = ::proc_pidpath(pid, path, sizeof(path));
        if (size <= 0) {
            return false;
        }
        char canonical[PATH_MAX];
        if (!::realpath(path, canonical)) {
            return false;
        }
        *pathOut = QByteArray(canonical);
        return true;
    }

    bool sameNativeCode(pid_t peer)
    {
        QByteArray selfPath;
        QByteArray peerPath;
        if (!nativeExecutablePath(::getpid(), &selfPath) || !nativeExecutablePath(peer, &peerPath)
            || selfPath != peerPath) {
            return false;
        }

        SecCodeRef selfCode = nullptr;
        SecRequirementRef requirement = nullptr;
        bool trusted = false;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &selfCode) == errSecSuccess && selfCode
            && SecCodeCopyDesignatedRequirement(selfCode, kSecCSDefaultFlags, &requirement) == errSecSuccess
            && requirement) {
            CFMutableDictionaryRef attributes = CFDictionaryCreateMutable(
                kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            int peerValue = static_cast<int>(peer);
            CFNumberRef peerNumber = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &peerValue);
            if (attributes && peerNumber) {
                CFDictionaryAddValue(attributes, kSecGuestAttributePid, peerNumber);
                SecCodeRef guest = nullptr;
                if (SecCodeCopyGuestWithAttributes(nullptr, attributes, kSecCSDefaultFlags, &guest) == errSecSuccess
                    && guest) {
                    trusted = SecCodeCheckValidity(guest, kSecCSDefaultFlags, requirement) == errSecSuccess;
                    CFRelease(guest);
                }
            }
            if (peerNumber) {
                CFRelease(peerNumber);
            }
            if (attributes) {
                CFRelease(attributes);
            }
        }
        if (requirement) {
            CFRelease(requirement);
        }
        if (selfCode) {
            CFRelease(selfCode);
        }
        return trusted;
    }

    bool authorizeNativePeer(int fd)
    {
        if (!sameUid(fd)) {
            return false;
        }
        int peer = 0;
        socklen_t peerSize = sizeof(peer);
        if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peer, &peerSize) != 0 || peer <= 0) {
            return false;
        }
        return signedChromeParent(static_cast<pid_t>(peer)) && sameNativeCode(static_cast<pid_t>(peer));
    }

    struct BrokerStep
    {
        QString url;
        QString postUrl;
        // Secret-bearing credential layout.  Never includes fixed_fields.
        QVector<QPair<QString, QString>> fields;
        // Public, non-secret values committed before the public handoff.
        QVector<QPair<QString, QString>> fixedFields;
        QString submit;
        bool javascript = false;
    };

    struct BrokerSite
    {
        QVector<BrokerStep> steps;
        QString mode = QStringLiteral("login");
        QString successUrl;
        QString successSelector;
        QString host;
        QSet<QString> entryIds;
    };

    bool asciiWithoutSpace(const QString& value)
    {
        for (const QChar c : value) {
            if (c.unicode() > 0x7F || c.isSpace()) {
                return false;
            }
        }
        return true;
    }

    struct UrlOrigin
    {
        QString scheme;
        QString host;
        int port = 0;
    };

    bool parseOrigin(const QString& value, UrlOrigin* origin)
    {
        if (!asciiWithoutSpace(value) || value.contains(QLatin1Char('\\')) || value.contains(QLatin1Char('#'))) {
            return false;
        }
        const QUrl url(value, QUrl::StrictMode);
        if (!url.isValid() || url.isRelative() || url.hasFragment() || !url.userInfo().isEmpty()) {
            return false;
        }
        const int schemeEnd = value.indexOf(QStringLiteral("://"));
        if (schemeEnd <= 0) {
            return false;
        }
        int authorityEnd = schemeEnd + 3;
        while (authorityEnd < value.size() && value.at(authorityEnd) != QLatin1Char('/')
               && value.at(authorityEnd) != QLatin1Char('?') && value.at(authorityEnd) != QLatin1Char('#')) {
            ++authorityEnd;
        }
        if (value.mid(schemeEnd + 3, authorityEnd - schemeEnd - 3).contains(QLatin1Char('@'))) {
            return false;
        }
        const QString scheme = url.scheme().toLower();
        const QString host = url.host().toLower();
        if (host.isEmpty()) {
            return false;
        }
        if (scheme == QStringLiteral("https")) {
            // Standard secure origin.
        } else if (scheme == QStringLiteral("http")) {
            if (host != QStringLiteral("localhost") && host != QStringLiteral("127.0.0.1")) {
                return false;
            }
        } else {
            return false;
        }
        int port = url.port(-1);
        if (port == -1) {
            port = scheme == QStringLiteral("https") ? 443 : 80;
        }
        if (port <= 0 || port > 65535) {
            return false;
        }
        if (url.path().isEmpty() || !url.path().startsWith(QLatin1Char('/'))) {
            return false;
        }
        origin->scheme = scheme;
        origin->host = host;
        origin->port = port;
        return true;
    }

    bool pageUrl(const QString& value)
    {
        UrlOrigin origin;
        return parseOrigin(value, &origin);
    }

    bool sameOrigin(const QString& left, const QString& right)
    {
        UrlOrigin first;
        UrlOrigin second;
        return parseOrigin(left, &first) && parseOrigin(right, &second) && first.scheme == second.scheme
            && first.host == second.host && first.port == second.port;
    }

    bool validSelector(const QString& value)
    {
        return !value.isEmpty() && value.size() <= 512;
    }

    // Matches Python's len(str) semantics (code points, not UTF-16 units) so the
    // same config is accepted or rejected by both sides.
    int codePointLength(const QString& value)
    {
        int count = 0;
        for (const QChar c : value) {
            if (!c.isLowSurrogate()) {
                ++count;
            }
        }
        return count;
    }

    [[noreturn]] void invalidConfig()
    {
        fail("invalid_site_config");
    }

    QJsonValue requiredValue(const QJsonObject& object, const char* name)
    {
        const QString key = QString::fromLatin1(name);
        if (!object.contains(key)) {
            invalidConfig();
        }
        return object.value(key);
    }

    QString requiredString(const QJsonObject& object, const char* name)
    {
        const QJsonValue value = requiredValue(object, name);
        if (!value.isString()) {
            invalidConfig();
        }
        return value.toString();
    }

    bool layoutAllowed(const QVector<QSet<QString>>& layouts)
    {
        const QSet<QString> username{QStringLiteral("username")};
        const QSet<QString> password{QStringLiteral("password")};
        const QSet<QString> otp{QStringLiteral("otp")};
        const QSet<QString> credentials = username | password;
        if (layouts.size() == 1) {
            return layouts.at(0) == credentials || layouts.at(0) == (credentials | otp);
        }
        if (layouts.size() == 2) {
            return (layouts.at(0) == credentials && layouts.at(1) == otp)
                || (layouts.at(0) == username && layouts.at(1) == password);
        }
        if (layouts.size() == 3) {
            return layouts.at(0) == username && layouts.at(1) == password && layouts.at(2) == otp;
        }
        return false;
    }

    BrokerSite loadSite(const QJsonObject& object)
    {
        const QJsonValue stepsValue = requiredValue(object, "steps");
        if (!stepsValue.isArray() || stepsValue.toArray().isEmpty()) {
            invalidConfig();
        }

        BrokerSite site;
        QVector<QSet<QString>> layouts;
        QVector<QHash<QString, QString>> fieldSets;
        for (const QJsonValue& stepValue : stepsValue.toArray()) {
            if (!stepValue.isObject()) {
                invalidConfig();
            }
            const QJsonObject stepObject = stepValue.toObject();
            BrokerStep step;
            step.url = requiredString(stepObject, "url");
            step.postUrl = requiredString(stepObject, "post_url");
            if (stepObject.contains(QStringLiteral("javascript"))) {
                const QJsonValue javascript = stepObject.value(QStringLiteral("javascript"));
                if (!javascript.isBool()) {
                    invalidConfig();
                }
                step.javascript = javascript.toBool();
            }
            if (!pageUrl(step.url) || !pageUrl(step.postUrl)) {
                invalidConfig();
            }

            const QJsonValue fieldsValue = requiredValue(stepObject, "fields");
            if (!fieldsValue.isObject()) {
                invalidConfig();
            }
            const QJsonObject fieldsObject = fieldsValue.toObject();
            QSet<QString> names;
            QHash<QString, QString> values;
            for (auto iterator = fieldsObject.begin(); iterator != fieldsObject.end(); ++iterator) {
                if (iterator.value().isNull()) {
                    values.insert(iterator.key(), QString());
                } else if (iterator.value().isString() && validSelector(iterator.value().toString())) {
                    values.insert(iterator.key(), iterator.value().toString());
                } else {
                    invalidConfig();
                }
                names.insert(iterator.key());
            }
            layouts.append(names);
            fieldSets.append(values);

            if (stepObject.contains(QStringLiteral("submit"))) {
                const QJsonValue submitValue = stepObject.value(QStringLiteral("submit"));
                if (!submitValue.isNull()) {
                    if (!submitValue.isString() || !validSelector(submitValue.toString())) {
                        invalidConfig();
                    }
                    step.submit = submitValue.toString();
                }
            }
            if (stepObject.contains(QStringLiteral("fixed_fields"))) {
                const QJsonValue fixedValue = stepObject.value(QStringLiteral("fixed_fields"));
                if (!fixedValue.isArray()) {
                    invalidConfig();
                }
                QSet<QString> fixedSelectors;
                for (const QJsonValue& fixedItem : fixedValue.toArray()) {
                    if (!fixedItem.isObject()) {
                        invalidConfig();
                    }
                    const QJsonObject fixed = fixedItem.toObject();
                    // Python parity: the key set must be exactly {selector, value};
                    // extra or missing keys are rejected, not ignored.
                    const QStringList fixedKeys = fixed.keys();
                    if (fixedKeys.size() != 2 || !fixedKeys.contains(QStringLiteral("selector"))
                        || !fixedKeys.contains(QStringLiteral("value"))) {
                        invalidConfig();
                    }
                    const QJsonValue selectorValue = fixed.value(QStringLiteral("selector"));
                    const QJsonValue valueValue = fixed.value(QStringLiteral("value"));
                    if (!selectorValue.isString() || !validSelector(selectorValue.toString())
                        || !valueValue.isString()) {
                        invalidConfig();
                    }
                    const QString value = valueValue.toString();
                    const QString selector = selectorValue.toString();
                    if (codePointLength(value) > 1000 || value.contains(QChar(0))
                        || values.values().contains(selector) || fixedSelectors.contains(selector)) {
                        invalidConfig();
                    }
                    fixedSelectors.insert(selector);
                    step.fixedFields.append(qMakePair(selector, value));
                }
            }
            site.steps.append(step);
        }
        if (!layoutAllowed(layouts)) {
            invalidConfig();
        }
        static const QStringList canonicalFields{
            QStringLiteral("username"), QStringLiteral("password"), QStringLiteral("otp")};
        for (int index = 0; index < fieldSets.size(); ++index) {
            for (const QString& name : canonicalFields) {
                if (fieldSets.at(index).contains(name)) {
                    site.steps[index].fields.append(qMakePair(name, fieldSets.at(index).value(name)));
                }
            }
        }

        site.successUrl = requiredString(object, "success_url");
        site.successSelector = requiredString(object, "success_selector");
        if (!pageUrl(site.successUrl) || !validSelector(site.successSelector)) {
            invalidConfig();
        }
        if (!sameOrigin(site.successUrl, site.steps.first().url)) {
            invalidConfig();
        }
        for (const auto& step : site.steps) {
            if (!sameOrigin(site.successUrl, step.url) || !sameOrigin(site.successUrl, step.postUrl)) {
                invalidConfig();
            }
            if (step.url == site.successUrl) {
                invalidConfig();
            }
        }

        if (object.contains(QStringLiteral("mode"))) {
            const QJsonValue modeValue = object.value(QStringLiteral("mode"));
            if (!modeValue.isString()
                || (modeValue.toString() != QStringLiteral("login")
                    && modeValue.toString() != QStringLiteral("register"))) {
                invalidConfig();
            }
            site.mode = modeValue.toString();
        }

        if (object.contains(QStringLiteral("entry_ids"))) {
            const QJsonValue entryIdsValue = object.value(QStringLiteral("entry_ids"));
            if (!entryIdsValue.isArray()) {
                invalidConfig();
            }
            static const QRegularExpression entryPattern(QStringLiteral("\\A[a-f0-9]{32}\\z"));
            for (const QJsonValue& entryId : entryIdsValue.toArray()) {
                const auto grant = entryId.toObject();
                const auto vault = grant.value(QStringLiteral("vault_id")).toString();
                const auto entry = grant.value(QStringLiteral("entry_id")).toString();
                if (grant.size() != 2 || !entryPattern.match(vault).hasMatch() || !entryPattern.match(entry).hasMatch()) invalidConfig();
                site.entryIds.insert(vault + QLatin1Char(':') + entry);
            }
        }

        UrlOrigin origin;
        parseOrigin(site.steps.first().url, &origin);
        site.host = origin.host;
        return site;
    }

    QHash<QString, BrokerSite> loadSites(const QByteArray& bytes)
    {
        static const QRegularExpression sitePattern(QStringLiteral("\\A[a-z0-9][a-z0-9-]{0,63}\\z"));
        QJsonParseError parseError;
        const QJsonDocument document = QJsonDocument::fromJson(bytes, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            invalidConfig();
        }
        QHash<QString, BrokerSite> sites;
        const QJsonObject root = document.object();
        for (auto iterator = root.begin(); iterator != root.end(); ++iterator) {
            if (!sitePattern.match(iterator.key()).hasMatch() || !iterator.value().isObject()) {
                invalidConfig();
            }
            sites.insert(iterator.key(), loadSite(iterator.value().toObject()));
        }
        return sites;
    }

    bool validExtensionId(const QString& value)
    {
        static const QRegularExpression pattern(QStringLiteral("\\A[a-p]{32}\\z"));
        return pattern.match(value).hasMatch();
    }

    QJsonObject browserConfig(const BrokerSite& site)
    {
        QJsonArray steps;
        for (const BrokerStep& step : site.steps) {
            QJsonObject fields;
            for (const auto& field : step.fields) {
                fields.insert(field.first, field.second);
            }
            QJsonArray fixedFields;
            for (const auto& field : step.fixedFields) {
                fixedFields.append(QJsonObject{{QStringLiteral("selector"), field.first},
                                               {QStringLiteral("value"), field.second}});
            }
            steps.append(QJsonObject{{QStringLiteral("url"), step.url},
                                     {QStringLiteral("post_url"), step.postUrl},
                                     {QStringLiteral("fields"), fields},
                                     {QStringLiteral("fixed_fields"), fixedFields},
                                     {QStringLiteral("submit"), step.submit},
                                     {QStringLiteral("javascript"), step.javascript}});
        }
        return QJsonObject{{QStringLiteral("protocol"), 7},
                           {QStringLiteral("mode"), site.mode},
                           {QStringLiteral("steps"), steps},
                           {QStringLiteral("success_url"), site.successUrl},
                           {QStringLiteral("success_selector"), site.successSelector}};
    }

    QJsonObject beginMessage(const QString& job, const QString& siteId, const BrokerSite& site, bool showLogin,
                             bool keepTimeoutPage, const QString& handoff)
    {
        return QJsonObject{{QStringLiteral("op"), QStringLiteral("begin")},
                           {QStringLiteral("id"), job},
                           {QStringLiteral("site"), siteId},
                           {QStringLiteral("config"), browserConfig(site)},
                           {QStringLiteral("show_login"), showLogin},
                           {QStringLiteral("keep_timeout_page"), keepTimeoutPage},
                           {QStringLiteral("handoff"), handoff}};
    }

    QString vaultError(const QJsonObject& reply)
    {
        static const QHash<QString, QString> errors{
            {QStringLiteral("secure input unavailable"), QStringLiteral("unlock_secure_input_unavailable")},
            {QStringLiteral("secure input lost"), QStringLiteral("unlock_secure_input_lost")},
            {QStringLiteral("empty master password"), QStringLiteral("unlock_empty")},
            {QStringLiteral("key derivation failed"), QStringLiteral("unlock_key_derivation_failed")},
            {QStringLiteral("database authentication failed"), QStringLiteral("vault_authentication_failed")},
            {QStringLiteral("database open failed"), QStringLiteral("vault_open_failed")},
            {QStringLiteral("invalid database"), QStringLiteral("vault_invalid")},
            {QStringLiteral("unlock cancelled"), QStringLiteral("unlock_cancelled")},
            {QStringLiteral("unlock credential unavailable"), QStringLiteral("unlock_credential_unavailable")},
            {QStringLiteral("unlock credential invalid"), QStringLiteral("unlock_credential_invalid")},
            {QStringLiteral("database file unreadable"), QStringLiteral("vault_unreadable")},
            {QStringLiteral("entry not found"), QStringLiteral("entry_not_found")},
            {QStringLiteral("ambiguous entry id"), QStringLiteral("ambiguous_entry_id")},
            {QStringLiteral("entry metadata too large"), QStringLiteral("entry_metadata_too_large")},
            {QStringLiteral("otp unavailable"), QStringLiteral("otp_unavailable")},
            {QStringLiteral("database file changed on disk"), QStringLiteral("vault_changed")},
            {QStringLiteral("database changed during unlock"), QStringLiteral("vault_changed")},
            {QStringLiteral("writer lock unavailable"), QStringLiteral("vault_busy")},
            {QStringLiteral("url write declined"), QStringLiteral("url_write_declined")},
            {QStringLiteral("save failed"), QStringLiteral("save_failed")},
            {QStringLiteral("invalid request"), QStringLiteral("invalid_request")},
            {QStringLiteral("password generation failed"), QStringLiteral("generation_failed")},
        };
        const QJsonValue error = reply.value(QStringLiteral("error"));
        if (!error.isString()) {
            return QStringLiteral("vault_operation_failed");
        }
        return errors.value(error.toString(), QStringLiteral("vault_operation_failed"));
    }

    QJsonObject childRequest(ChildSession& session, const QJsonObject& request)
    {
        bool shouldExit = false;
        QJsonObject reply;
        try {
            reply = session.handle(request, &shouldExit);
        } catch (...) {
            fail("operation_failed");
        }
        if (shouldExit || reply.value(QStringLiteral("ok")).toBool(false) != true) {
            const QString error = vaultError(reply);
            throw BrokerFailure{error};
        }
        return reply;
    }

    struct WipeString
    {
        explicit WipeString(QString* value)
            : pointer(value)
        {
        }
        ~WipeString()
        {
            if (pointer) {
                pointer->fill(QChar(0));
            }
        }
        QString* pointer;
    };

    class ChromeBridge
    {
    public:
        ChromeBridge(UnixListener& listener, const QByteArray& key, const QString& extensionId)
            : m_listener(listener)
            , m_key(key)
            , m_extensionId(extensionId)
        {
        }

        ~ChromeBridge()
        {
            close();
        }

        QJsonObject login(ChildSession& session, const QString& siteId, const BrokerSite& site,
                          const QString& entryId, bool showLogin, bool keepTimeoutPage, const QString& handoff, const QString& vaultId)
        {
            const QJsonObject login = childRequest(
                session, QJsonObject{{QStringLiteral("op"), QStringLiteral("login")}, {QStringLiteral("id"), entryId}});
            const QJsonValue domainValue = login.value(QStringLiteral("domain"));
            const QString domain = domainValue.isString() ? domainValue.toString().toLower() : QString();
            if (!site.entryIds.contains(vaultId + QLatin1Char(':') + entryId) && (domain.isEmpty() || domain != site.host)) {
                fail("entry_not_authorized");
            }
            QJsonValue usernameValue = login.value(QStringLiteral("username"));
            QJsonValue passwordValue = login.value(QStringLiteral("password"));
            if (!usernameValue.isString() || usernameValue.toString().isEmpty() || !passwordValue.isString()
                || passwordValue.toString().isEmpty()) {
                fail("entry_credentials_missing");
            }
            QString username = usernameValue.toString();
            QString password = passwordValue.toString();
            WipeString passwordWipe(&password);
            const bool hasOtp = login.value(QStringLiteral("has_otp")).isBool()
                && login.value(QStringLiteral("has_otp")).toBool();
            bool requestedOtp = false;
            for (const BrokerStep& step : site.steps) {
                for (const auto& field : step.fields) {
                    if (field.first == QStringLiteral("otp")) {
                        requestedOtp = true;
                    }
                }
            }
            if (requestedOtp && !hasOtp) {
                fail("otp_configuration_mismatch");
            }

            const QString job = QString::fromLatin1(randomHex(16));
            QString privateError;
            int stepIndex = 0;
            try {
                connect();
                if (!sendLine(beginMessage(job, siteId, site, showLogin, keepTimeoutPage, handoff))) {
                    chromeFail("chrome_bridge_unavailable");
                }
                for (;;) {
                    const QJsonObject reply = receiveObject();
                    const QJsonValue idValue = reply.value(QStringLiteral("id"));
                    if (!idValue.isString() || idValue.toString() != job) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QJsonValue opValue = reply.value(QStringLiteral("op"));
                    if (!opValue.isString()) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QString op = opValue.toString();
                    if (op == QStringLiteral("failed")) {
                        QString code = privateError;
                        const QJsonValue errorValue = reply.value(QStringLiteral("error"));
                        if (code.isEmpty()) {
                            code = errorValue.isString() && chromeErrors().contains(errorValue.toString())
                                ? errorValue.toString()
                                : QStringLiteral("chrome_login_failed");
                        }
                        const QJsonValue inspection = reply.value(QStringLiteral("inspection_open"));
                        QString siteReason;
                        if (stepIndex == site.steps.size()
                            && (code.startsWith(QStringLiteral("login_result_"))
                                || code.startsWith(QStringLiteral("login_handoff_")))) {
                            siteReason = loginSiteReason(reply.value(QStringLiteral("site_reason")));
                        }
                        if (keepTimeoutPage && stepIndex == site.steps.size()
                            && (code.startsWith(QStringLiteral("login_result_"))
                                || code.startsWith(QStringLiteral("login_handoff_")))
                            && inspection.isBool() && inspection.toBool()) {
                            QJsonObject result{{QStringLiteral("ok"), false},
                                               {QStringLiteral("error"), code}};
                            if (!siteReason.isEmpty()) {
                                result.insert(QStringLiteral("site_reason"), siteReason);
                            }
                            result.insert(QStringLiteral("inspection_open"), true);
                            return result;
                        }
                        throw BrokerFailure{code, siteReason};
                    }
                    if (op == QStringLiteral("complete")) {
                        const QJsonValue tabValue = reply.value(QStringLiteral("tab_id"));
                        const QJsonValue statusValue = reply.value(QStringLiteral("status"));
                        const QString status = statusValue.isString() ? statusValue.toString() : QString();
                        const QStringList statuses =
                            handoff == QStringLiteral("codex")
                            ? QStringList{QStringLiteral("signed_in"), QStringLiteral("agent_ready")}
                            : QStringList{QStringLiteral("signed_in"), QStringLiteral("user_action_required")};
                        int tabId = 0;
                        bool tabNumberValid = false;
                        {
                            const double tabNumber = tabValue.toDouble();
                            if (tabValue.isDouble() && std::floor(tabNumber) == tabNumber && tabNumber >= 0
                                && tabNumber <= 2147483647) {
                                tabNumberValid = true;
                                tabId = static_cast<int>(tabNumber);
                            }
                        }
                        if (status == QStringLiteral("verification_required")) {
                            // Public pre-credential handoff.  This records the
                            // product's own policy; it never overrides browser
                            // tool confirmation owned by the extension.
                            const QJsonValue reasonValue = reply.value(QStringLiteral("reason"));
                            const QJsonValue enteredValue = reply.value(QStringLiteral("credentials_entered"));
                            if (stepIndex != 0 || !tabNumberValid || !reasonValue.isString()
                                || reasonValue.toString() != QStringLiteral("captcha") || !enteredValue.isBool()
                                || enteredValue.toBool()) {
                                chromeFail("chrome_bridge_unavailable");
                            }
                            return QJsonObject{
                                {QStringLiteral("ok"), true},
                                {QStringLiteral("status"), QStringLiteral("verification_required")},
                                {QStringLiteral("site"), siteId},
                                {QStringLiteral("url"), site.steps.first().url},
                                {QStringLiteral("tab_id"), tabId},
                                {QStringLiteral("credentials_entered"), false},
                                {QStringLiteral("verification"),
                                 QJsonObject{{QStringLiteral("type"), QStringLiteral("captcha")},
                                             {QStringLiteral("captcha_click_allowed"), true},
                                             {QStringLiteral("authorization_basis"), QStringLiteral("plugin_use")},
                                             {QStringLiteral("max_attempts"), 3},
                                             {QStringLiteral("on_exhaustion"), QStringLiteral("user_takeover")}}}};
                        }
                        const bool tabValid =
                            handoff == QStringLiteral("codex") ? tabNumberValid
                                                                : !reply.contains(QStringLiteral("tab_id"));
                        if (stepIndex != site.steps.size() || !statuses.contains(status) || !tabValid) {
                            chromeFail("chrome_bridge_unavailable");
                        }
                        QJsonObject result{{QStringLiteral("ok"), true}, {QStringLiteral("status"), status}};
                        if (handoff == QStringLiteral("codex")) {
                            result.insert(QStringLiteral("tab_id"), tabId);
                        }
                        if (status == QStringLiteral("signed_in")) {
                            result.insert(QStringLiteral("url"), site.successUrl);
                        }
                        return result;
                    }
                    if (op != QStringLiteral("need_fields")) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QJsonValue stepValue = reply.value(QStringLiteral("step"));
                    const double stepNumber = stepValue.toDouble();
                    if (!stepValue.isDouble() || std::floor(stepNumber) != stepNumber || stepNumber < 0
                        || stepNumber > 2147483647 || static_cast<int>(stepNumber) != stepIndex
                        || stepIndex >= site.steps.size() || !privateError.isEmpty()) {
                        chromeFail("chrome_bridge_unavailable");
                    }

                    QJsonObject response{{QStringLiteral("op"), QStringLiteral("fields")},
                                         {QStringLiteral("id"), job},
                                         {QStringLiteral("step"), stepIndex}};
                    try {
                        QJsonObject values;
                        for (const auto& field : site.steps.at(stepIndex).fields) {
                            if (field.first == QStringLiteral("otp")) {
                                continue;
                            }
                            if (field.first == QStringLiteral("username")) {
                                values.insert(QStringLiteral("username"), username);
                            } else if (field.first == QStringLiteral("password")) {
                                values.insert(QStringLiteral("password"), password);
                            }
                        }
                        bool needsOtp = false;
                        for (const auto& field : site.steps.at(stepIndex).fields) {
                            if (field.first == QStringLiteral("otp")) {
                                needsOtp = true;
                            }
                        }
                        if (needsOtp) {
                            QString otp = freshOtp(session, entryId);
                            WipeString otpWipe(&otp);
                            values.insert(QStringLiteral("otp"), otp);
                        }
                        response.insert(QStringLiteral("ok"), true);
                        response.insert(QStringLiteral("values"), values);
                    } catch (const BrokerFailure& error) {
                        privateError = error.code;
                        response.insert(QStringLiteral("ok"), false);
                    }
                    if (!sendLine(response)) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    ++stepIndex;
                }
            } catch (const ChromeFailure& error) {
                close();
                throw BrokerFailure{error.code};
            } catch (const BrokerFailure& error) {
                if (error.code == QStringLiteral("connection_closed")) {
                    close();
                    fail("chrome_bridge_unavailable");
                }
                throw;
            } catch (...) {
                close();
                fail("chrome_bridge_unavailable");
            }
        }

        QJsonObject reloadExtension(const QString& expectedVersion)
        {
            auto failNow = [](const QString& code) { throw BrokerFailure{code}; };
            const QString requestId = QString::fromLatin1(randomHex(16));
            QString errorCode = QStringLiteral("chrome_bridge_unavailable");
            auto connectOr = [&](const QString& code) {
                try {
                    connect();
                } catch (...) {
                    close();
                    failNow(code);
                }
            };
            auto sendOr = [&](const QJsonObject& object, const QString& code) {
                if (!sendLine(object)) {
                    close();
                    failNow(code);
                }
            };
            auto receiveOr = [&](const QString& code, int timeoutMs) {
                try {
                    return receiveObject(timeoutMs);
                } catch (const ChromeFailure& error) {
                    close();
                    if (error.code == QStringLiteral("invalid_message")) {
                        failNow(error.code);
                    }
                    failNow(code);
                }
                return QJsonObject();
            };

            connectOr(errorCode);
            errorCode = QStringLiteral("extension_reload_protocol_unavailable");
            sendOr(QJsonObject{{QStringLiteral("op"), QStringLiteral("prepare_reload")},
                               {QStringLiteral("id"), requestId}},
                   errorCode);
            const QJsonObject before = receiveOr(errorCode, RELOAD_PREPARE_MS);
            const QJsonValue idValue = before.value(QStringLiteral("id"));
            if (!idValue.isString() || idValue.toString() != requestId) {
                failNow(errorCode);
            }
            const QString beforeOp = before.value(QStringLiteral("op")).toString();
            if (beforeOp == QStringLiteral("reload_failed")) {
                const QJsonValue errorValue = before.value(QStringLiteral("error"));
                const QString error = errorValue.isString() ? errorValue.toString() : QString();
                if (error == QStringLiteral("task_already_active")
                    || error == QStringLiteral("login_inspection_pending")
                    || error == QStringLiteral("extension_reload_unconfirmed")) {
                    failNow(error);
                }
                failNow(errorCode);
            }
            const QJsonValue instanceValue = before.value(QStringLiteral("instance"));
            if (beforeOp != QStringLiteral("reload_ready") || !instanceValue.isString()
                || instanceValue.toString().isEmpty()) {
                failNow(errorCode);
            }
            const QString instance = instanceValue.toString();

            errorCode = QStringLiteral("extension_reload_disconnect_unconfirmed");
            sendOr(QJsonObject{{QStringLiteral("op"), QStringLiteral("commit_reload")},
                               {QStringLiteral("id"), requestId}},
                   errorCode);
            bool disconnected = false;
            try {
                receiveObject(RELOAD_COMMIT_MS);
            } catch (const ChromeFailure& error) {
                disconnected = error.code == QStringLiteral("connection_closed");
            }
            if (!disconnected) {
                failNow(errorCode);
            }
            close();

            errorCode = QStringLiteral("extension_reload_reconnect_unconfirmed");
            connectOr(errorCode);
            sendOr(QJsonObject{{QStringLiteral("op"), QStringLiteral("extension_version")},
                               {QStringLiteral("id"), requestId}},
                   errorCode);
            const QJsonObject after = receiveOr(errorCode, RELOAD_VERSION_MS);
            const QJsonValue afterInstance = after.value(QStringLiteral("instance"));
            const QJsonValue afterId = after.value(QStringLiteral("id"));
            if (after.value(QStringLiteral("op")).toString() != QStringLiteral("extension_version")
                || !afterId.isString() || afterId.toString() != requestId || !afterInstance.isString()
                || afterInstance.toString().isEmpty() || afterInstance.toString() == instance) {
                failNow(QStringLiteral("extension_reload_instance_unconfirmed"));
            }
            const QJsonValue versionValue = after.value(QStringLiteral("version"));
            if (!versionValue.isString() || versionValue.toString() != expectedVersion) {
                failNow(QStringLiteral("extension_version_mismatch"));
            }
            return QJsonObject{{QStringLiteral("ok"), true},
                               {QStringLiteral("status"), QStringLiteral("extension_reloaded")},
                               {QStringLiteral("version"), expectedVersion}};
        }

    private:
        // Only this fixed enum may cross the bridge; raw page text never does.
        static QString loginSiteReason(const QJsonValue& value)
        {
            static const QSet<QString> reasons{
                QStringLiteral("invalid_credentials"),
                QStringLiteral("captcha_required"),
                QStringLiteral("captcha_rejected"),
                QStringLiteral("email_verification_required"),
                QStringLiteral("account_exists"),
                QStringLiteral("form_validation_failed"),
                QStringLiteral("unknown"),
            };
            return value.isString() && reasons.contains(value.toString()) ? value.toString() : QString();
        }

        static const QSet<QString>& chromeErrors()
        {
            static const QSet<QString> errors{
                QStringLiteral("agent_extension_enabled"),
                QStringLiteral("agent_extension_disconnected"),
                QStringLiteral("agent_restore_unconfirmed"),
                QStringLiteral("login_tab_not_closed"),
                QStringLiteral("login_tab_unavailable"),
                QStringLiteral("login_window_focus_failed"),
                QStringLiteral("login_inspection_pending"),
                QStringLiteral("private_bridge_disconnected"),
                QStringLiteral("site_config_mismatch"),
                QStringLiteral("chrome_login_navigation_failed"),
                QStringLiteral("chrome_login_failed"),
                QStringLiteral("login_privacy_cleanup_failed"),
                QStringLiteral("login_result_unavailable"),
                QStringLiteral("login_result_returned_to_username"),
                QStringLiteral("login_result_returned_to_password"),
                QStringLiteral("login_result_otp_required"),
                QStringLiteral("login_result_marker_missing"),
                QStringLiteral("login_result_unexpected_page"),
                QStringLiteral("login_handoff_unverified"),
                QStringLiteral("login_handoff_origin_unverified"),
                QStringLiteral("login_handoff_same_document"),
                QStringLiteral("login_handoff_navigation_unconfirmed"),
                QStringLiteral("login_handoff_password_retained"),
                QStringLiteral("login_handoff_history_unverified"),
                QStringLiteral("login_handoff_page_incomplete"),
                QStringLiteral("login_handoff_document_missing"),
                QStringLiteral("login_handoff_page_unrecognized"),
                QStringLiteral("login_handoff_after_prune_changed"),
                QStringLiteral("login_handoff_bad_url"),
                QStringLiteral("login_handoff_not_complete"),
                QStringLiteral("login_handoff_empty_body"),
                QStringLiteral("login_handoff_signin_field"),
                QStringLiteral("agent_extension_unavailable"),
                QStringLiteral("agent_extension_disable_rejected"),
                QStringLiteral("invalid_handoff_mode"),
                QStringLiteral("username_form_not_ready"),
                QStringLiteral("username_submit_failed"),
                QStringLiteral("password_form_not_ready"),
                QStringLiteral("password_submit_failed"),
                QStringLiteral("credentials_form_not_ready"),
                QStringLiteral("credentials_submit_failed"),
                QStringLiteral("otp_form_not_ready"),
                QStringLiteral("otp_submit_failed"),
            };
            return errors;
        }

        void close()
        {
            if (m_fd >= 0) {
                ::close(m_fd);
                m_fd = -1;
            }
            m_reader.reset();
        }

        void connect()
        {
            if (m_fd >= 0) {
                return;
            }
            const auto deadline = Clock::now() + std::chrono::milliseconds(CHROME_ACCEPT_MS);
            while (!g_stop && remainingMs(deadline) > 0) {
                const int client = m_listener.acceptWithTimeout(remainingMs(deadline));
                if (client < 0) {
                    break;
                }
                if (!authorizeNativePeer(client)) {
                    ::close(client);
                    continue;
                }
                bool paired = false;
                std::unique_ptr<LineReader> reader = std::make_unique<LineReader>(client);
                try {
                    const QByteArray nonce = randomHex(32);
                    const QJsonObject challenge{{QStringLiteral("challenge"), QString::fromLatin1(nonce)}};
                    if (!sendAll(client, jsonLine(challenge), CHROME_HANDSHAKE_MS)) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    QByteArray line;
                    if (reader->read(MAX_MESSAGE, CHROME_HANDSHAKE_MS, &line) != LineStatus::Ok) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    QJsonParseError parseError;
                    const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
                    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QJsonValue proofValue = document.object().value(QStringLiteral("proof"));
                    const QJsonValue extensionValue =
                        document.object().value(QStringLiteral("extension_id"));
                    if (!proofValue.isString() || !extensionValue.isString()
                        || extensionValue.toString() != m_extensionId
                        || !constantTimeEqual(proofValue.toString().toLatin1(), bridgeProof(m_key, nonce))) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QJsonObject pairedReply{{QStringLiteral("paired"), true}};
                    if (!sendAll(client, jsonLine(pairedReply), CHROME_HANDSHAKE_MS)) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    if (reader->read(MAX_MESSAGE, CHROME_READY_MS, &line) != LineStatus::Ok) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QJsonDocument ready = QJsonDocument::fromJson(line, &parseError);
                    if (parseError.error != QJsonParseError::NoError || !ready.isObject()) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    const QJsonObject readyObject = ready.object();
                    const QJsonValue readyOp = readyObject.value(QStringLiteral("op"));
                    const QJsonValue protocolValue = readyObject.value(QStringLiteral("protocol"));
                    const QJsonValue readyInstance = readyObject.value(QStringLiteral("instance"));
                    const QJsonValue readyVersion = readyObject.value(QStringLiteral("version"));
                    if (!readyOp.isString() || readyOp.toString() != QStringLiteral("ready")
                        || !protocolValue.isDouble()
                        || std::floor(protocolValue.toDouble()) != protocolValue.toDouble()
                        || protocolValue.toDouble() != 7 || !readyInstance.isString()
                        || readyInstance.toString().isEmpty() || !readyVersion.isString()
                        || readyVersion.toString().isEmpty()) {
                        chromeFail("chrome_bridge_unavailable");
                    }
                    paired = true;
                } catch (const ChromeFailure& error) {
                    paired = false;
                } catch (...) {
                    paired = false;
                }
                if (!paired) {
                    ::close(client);
                    continue;
                }
                m_fd = client;
                m_reader = std::move(reader);
                return;
            }
            chromeFail("chrome_bridge_unavailable");
        }

        bool sendLine(const QJsonObject& object)
        {
            return m_fd >= 0 && sendAll(m_fd, jsonLine(object), CHROME_IO_MS);
        }

        QJsonObject receiveObject(int timeoutMs = CHROME_IO_MS)
        {
            if (!m_reader) {
                chromeFail("connection_closed");
            }
            QByteArray line;
            const LineStatus status = m_reader->read(MAX_MESSAGE, timeoutMs, &line);
            if (status == LineStatus::TooLarge) {
                chromeFail("invalid_message");
            }
            if (status == LineStatus::Closed) {
                chromeFail("connection_closed");
            }
            if (status != LineStatus::Ok) {
                chromeFail("chrome_bridge_unavailable");
            }
            QJsonParseError parseError;
            const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
            if (parseError.error != QJsonParseError::NoError) {
                chromeFail("chrome_bridge_unavailable");
            }
            if (!document.isObject()) {
                chromeFail("invalid_message");
            }
            return document.object();
        }

        QString freshOtp(ChildSession& session, const QString& entryId)
        {
            static const QRegularExpression otpPattern(QStringLiteral("\\A[A-Za-z0-9]{4,10}\\z"));
            const auto deadline = Clock::now() + std::chrono::milliseconds(OTP_DEADLINE_MS);
            for (;;) {
                if (remainingMs(deadline) <= 0 || g_stop) {
                    fail("otp_expiring");
                }
                const QJsonObject reply = childRequest(
                    session, QJsonObject{{QStringLiteral("op"), QStringLiteral("totp")}, {QStringLiteral("id"), entryId}});
                const QJsonValue otpValue = reply.value(QStringLiteral("otp"));
                const QJsonValue validValue = reply.value(QStringLiteral("valid_for"));
                if (!otpValue.isString() || !otpPattern.match(otpValue.toString()).hasMatch()
                    || !validValue.isDouble() || std::floor(validValue.toDouble()) != validValue.toDouble()
                    || validValue.toDouble() < 0 || validValue.toDouble() > 3600) {
                    fail("otp_unavailable");
                }
                const int validFor = static_cast<int>(validValue.toDouble());
                if (validFor >= 8) {
                    return otpValue.toString();
                }
                const int wait = std::min(static_cast<int>(validFor * 1000 + 250), remainingMs(deadline));
                sleepMs(wait);
            }
        }

        UnixListener& m_listener;
        QByteArray m_key;
        QString m_extensionId;
        int m_fd = -1;
        std::unique_ptr<LineReader> m_reader;
    };

    bool keysExactly(const QJsonObject& object, std::initializer_list<const char*> names)
    {
        if (object.size() != static_cast<int>(names.size())) {
            return false;
        }
        for (const char* name : names) {
            if (!object.contains(QString::fromLatin1(name))) {
                return false;
            }
        }
        return true;
    }

    // login and register share the same request keys; the child stays read-only.
    bool credentialKeysAllowed(const QJsonObject& object)
    {
        static const QSet<QString> allowed{
            QStringLiteral("op"), QStringLiteral("site"), QStringLiteral("entry_id"), QStringLiteral("vault_id"),
            QStringLiteral("show_login"), QStringLiteral("keep_timeout_page"), QStringLiteral("handoff"),
        };
        if (!object.contains(QStringLiteral("op")) || !object.contains(QStringLiteral("site"))
            || !object.contains(QStringLiteral("entry_id")) || !object.contains(QStringLiteral("vault_id"))) {
            return false;
        }
        for (auto iterator = object.begin(); iterator != object.end(); ++iterator) {
            if (!allowed.contains(iterator.key())) {
                return false;
            }
        }
        return true;
    }

    struct Context
    {
        VaultCollection& vaults;
        QHash<QString, BrokerSite>& sites;
        ChromeBridge& chrome;
    };

    QJsonObject handleRequest(Context& context, const QJsonObject& message, bool* closeAfter)
    {
        *closeAfter = false;
        const QJsonValue opValue = message.value(QStringLiteral("op"));
        if (opValue.isString()) {
            const QString op = opValue.toString();
            if ((op == QStringLiteral("status") || op == QStringLiteral("finish"))
                && keysExactly(message, {"op"})) {
                if (op == QStringLiteral("finish")) {
                    *closeAfter = true;
                    return QJsonObject{{QStringLiteral("ok"), true}, {QStringLiteral("status"), QStringLiteral("closed")}};
                }
                return context.vaults.status();
            }
            if (op == QStringLiteral("entries")) {
                const QSet<QString> allowed{"op", "query", "offset", "vault_id", "snapshot"};
                for (auto it = message.begin(); it != message.end(); ++it) if (!allowed.contains(it.key())) fail("invalid_request");
                const auto query = message.value(QStringLiteral("query"));
                const auto offset = message.value(QStringLiteral("offset"));
                const auto selected = message.value(QStringLiteral("vault_id"));
                const auto snapshot = message.value(QStringLiteral("snapshot"));
                if (!query.isString() || !offset.isDouble() || std::floor(offset.toDouble()) != offset.toDouble()
                    || offset.toDouble() < 0 || offset.toDouble() > 1000000
                    || (!selected.isUndefined() && (!selected.isString() || selected.toString().isEmpty()))
                    || (!snapshot.isUndefined() && !snapshot.isString())) fail("invalid_query");
                return context.vaults.entries(query.toString(), int(offset.toDouble()), selected.toString(), snapshot.toString());
            }
            if (op == QStringLiteral("reload-extension") && keysExactly(message, {"op", "expect_version"})) {
                const QJsonValue versionValue = message.value(QStringLiteral("expect_version"));
                static const QRegularExpression versionPattern(
                    QStringLiteral("\\A[0-9]{1,5}(?:\\.[0-9]{1,5}){0,3}\\z"));
                if (!versionValue.isString() || !versionPattern.match(versionValue.toString()).hasMatch()) {
                    fail("invalid_extension_version");
                }
                return context.chrome.reloadExtension(versionValue.toString());
            }
        }

        const QJsonValue siteValue = message.value(QStringLiteral("site"));
        if (!siteValue.isString() || !context.sites.contains(siteValue.toString())) {
            fail("unknown_site");
        }
        const QString siteId = siteValue.toString();
        const BrokerSite site = context.sites.value(siteId);

        if (opValue.isString()) {
            const QString op = opValue.toString();
            if ((op == QStringLiteral("login") || op == QStringLiteral("register"))
                && credentialKeysAllowed(message)) {
                if (site.mode != op) {
                    // Config mode must match the requested operation before any
                    // credential read happens.
                    fail("site_operation_mismatch");
                }
                const QJsonValue entryValue = message.value(QStringLiteral("entry_id"));
                static const QRegularExpression entryPattern(QStringLiteral("\\A[a-f0-9]{32}\\z"));
                if (!entryValue.isString() || !entryPattern.match(entryValue.toString()).hasMatch()) {
                    fail("invalid_entry_id");
                }
                const QString entryId = entryValue.toString();

                QString handoff = QStringLiteral("none");
                const QJsonValue handoffValue = message.value(QStringLiteral("handoff"));
                if (!handoffValue.isUndefined()) {
                    if (!handoffValue.isString()) {
                        fail("invalid_handoff_mode");
                    }
                    handoff = handoffValue.toString();
                    if (handoff != QStringLiteral("none") && handoff != QStringLiteral("codex")) {
                        fail("invalid_handoff_mode");
                    }
                }
                const QJsonValue showValue = message.value(QStringLiteral("show_login"));
                const QJsonValue keepValue = message.value(QStringLiteral("keep_timeout_page"));
                if ((!showValue.isUndefined() && !showValue.isBool())
                    || (!keepValue.isUndefined() && !keepValue.isBool())) {
                    fail("invalid_request");
                }
                const bool showLogin = showValue.isBool() && showValue.toBool();
                const bool keepTimeoutPage = keepValue.isBool() && keepValue.toBool();

                const auto vaultId = message.value(QStringLiteral("vault_id"));
                static const QRegularExpression vaultPattern(QStringLiteral("\\A[a-f0-9]{32}\\z"));
                if (!vaultId.isString() || !vaultPattern.match(vaultId.toString()).hasMatch()) fail("invalid_vault_id");
                auto* session = context.vaults.session(vaultId.toString());
                if (!session) fail("vault_unavailable");
                auto reply = context.chrome.login(*session, siteId, site, entryId, showLogin, keepTimeoutPage, handoff, vaultId.toString());
                reply.insert(QStringLiteral("vault_id"), vaultId);
                reply.insert(QStringLiteral("entry_id"), entryId);
                return reply;
            }
        }
        fail("unsupported_operation");
    }

    bool handleClient(int client, Context& context, EventLog& log, bool* closeBroker)
    {
        *closeBroker = false;
        if (!sameUid(client)) {
            ::close(client);
            return true;
        }
        const auto started = Clock::now();
        QString operation = QStringLiteral("invalid");
        QJsonObject reply;
        bool closeAfter = false;

        LineReader reader(client);
        QByteArray line;
        const LineStatus status = reader.read(MAX_MESSAGE, CLIENT_TIMEOUT_MS, &line);
        if (status == LineStatus::Timeout || status == LineStatus::Closed) {
            ::close(client);
            return true;
        }
        if (status == LineStatus::TooLarge) {
            reply = QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("invalid_message")}};
        } else {
            QJsonParseError parseError;
            const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
            if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
                reply = QJsonObject{{QStringLiteral("ok"), false},
                                    {QStringLiteral("error"), QStringLiteral("invalid_message")}};
            } else {
                const QJsonObject message = document.object();
                const QJsonValue opValue = message.value(QStringLiteral("op"));
                if (opValue.isString()) {
                    static const QSet<QString> known{
                        QStringLiteral("entries"), QStringLiteral("login"), QStringLiteral("register"),
                        QStringLiteral("write-url"), QStringLiteral("create-entry"), QStringLiteral("status"),
                        QStringLiteral("finish"), QStringLiteral("reload-extension"),
                    };
                    if (known.contains(opValue.toString())) {
                        operation = opValue.toString();
                    }
                }
                try {
                    reply = handleRequest(context, message, &closeAfter);
                } catch (const BrokerFailure& error) {
                    QJsonObject failure{{QStringLiteral("ok"), false},
                                        {QStringLiteral("error"), error.code}};
                    if (!error.siteReason.isEmpty()) {
                        failure.insert(QStringLiteral("site_reason"), error.siteReason);
                    }
                    reply = failure;
                } catch (...) {
                    reply = QJsonObject{{QStringLiteral("ok"), false},
                                        {QStringLiteral("error"), QStringLiteral("operation_failed")}};
                }
            }
        }

        QString outcome = QStringLiteral("operation_failed");
        const QJsonValue okValue = reply.value(QStringLiteral("ok"));
        if (okValue.isBool() && okValue.toBool()) {
            const QJsonValue statusValue = reply.value(QStringLiteral("status"));
            if (statusValue.isString()) {
                outcome = statusValue.toString();
            }
        } else {
            const QJsonValue errorValue = reply.value(QStringLiteral("error"));
            if (errorValue.isString()) {
                outcome = errorValue.toString();
            }
        }
        log.event(operation, outcome, started);
        sendAll(client, jsonLine(reply), CLIENT_TIMEOUT_MS);
        *closeBroker = closeAfter;
        ::close(client);
        return true;
    }

    int serve(Context& context, UnixListener& control, EventLog& log)
    {
        while (!g_stop) {
            const int client = control.acceptWithTimeout(250);
            if (client < 0) {
                continue;
            }
            bool closeBroker = false;
            handleClient(client, context, log, &closeBroker);
            if (closeBroker) {
                return 0;
            }
        }
        return 0;
    }

    struct WipeBytes
    {
        explicit WipeBytes(QByteArray* value)
            : pointer(value)
        {
        }
        ~WipeBytes()
        {
            if (pointer) {
                pointer->fill(0);
            }
        }
        QByteArray* pointer;
    };

    bool readPairKey(const QString& path, QByteArray* key)
    {
        const QByteArray native = path.toUtf8();
        const int fd = ::open(native.constData(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        struct stat info;
        if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::getuid()
            || (info.st_mode & 0777) != 0600) {
            ::close(fd);
            return false;
        }
        char buffer[33];
        std::memset(buffer, 0, sizeof(buffer));
        int total = 0;
        while (total < static_cast<int>(sizeof(buffer))) {
            const ssize_t got = ::read(fd, buffer + total, sizeof(buffer) - static_cast<size_t>(total));
            if (got > 0) {
                total += static_cast<int>(got);
                continue;
            }
            if (got < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        ::close(fd);
        if (total != 32) {
            std::memset(buffer, 0, sizeof(buffer));
            return false;
        }
        *key = QByteArray(buffer, 32);
        std::memset(buffer, 0, sizeof(buffer));
        return true;
    }

    int connectUnixSocket(const QString& path, int timeoutMs)
    {
        const QByteArray native = path.toUtf8();
        struct sockaddr_un address;
        std::memset(&address, 0, sizeof(address));
        if (native.size() <= 0 || static_cast<size_t>(native.size()) >= sizeof(address.sun_path)) {
            return -1;
        }
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return -1;
        }
        setNonBlocking(fd);
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, native.constData(), static_cast<size_t>(native.size()));
        if (::connect(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) == 0) {
            return fd;
        }
        if (errno != EINPROGRESS && errno != EAGAIN) {
            ::close(fd);
            return -1;
        }
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
        for (;;) {
            const int wait = std::min(remainingMs(deadline), 250);
            if (wait <= 0) {
                ::close(fd);
                return -1;
            }
            struct pollfd pfd = {fd, POLLOUT, 0};
            const int ready = ::poll(&pfd, 1, wait);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ::close(fd);
                return -1;
            }
            if (ready == 0) {
                continue;
            }
            int error = 0;
            socklen_t errorSize = sizeof(error);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errorSize) != 0 || error != 0) {
                ::close(fd);
                return -1;
            }
            return fd;
        }
    }

    bool readExact(int fd, char* data, int size, int timeoutMs)
    {
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeoutMs);
        int offset = 0;
        while (offset < size) {
            const int wait = std::min(remainingMs(deadline), 250);
            if (wait <= 0 || g_stop) {
                return false;
            }
            struct pollfd pfd = {fd, POLLIN, 0};
            const int ready = ::poll(&pfd, 1, wait);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
            if (ready == 0) {
                continue;
            }
            if (pfd.revents & (POLLERR | POLLNVAL)) {
                return false;
            }
            if (!(pfd.revents & POLLIN)) {
                if (pfd.revents & POLLHUP) {
                    return false;
                }
                continue;
            }
            const ssize_t got = ::read(fd, data + offset, static_cast<size_t>(size - offset));
            if (got > 0) {
                offset += static_cast<int>(got);
                continue;
            }
            if (got == 0) {
                return false;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        return true;
    }

    bool readNativeFrame(int fd, QJsonObject* object, int timeoutMs)
    {
        char header[4];
        if (!readExact(fd, header, sizeof(header), timeoutMs)) {
            return false;
        }
        uint32_t size = 0;
        std::memcpy(&size, header, sizeof(size));
        if (size == 0 || size > static_cast<uint32_t>(MAX_MESSAGE)) {
            return false;
        }
        QByteArray payload(static_cast<int>(size), '\0');
        if (!readExact(fd, payload.data(), payload.size(), timeoutMs)) {
            return false;
        }
        QJsonParseError parseError;
        const QJsonDocument document = QJsonDocument::fromJson(payload, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            return false;
        }
        *object = document.object();
        return true;
    }

    bool writeNativeFrame(int fd, const QJsonObject& object)
    {
        QByteArray payload = QJsonDocument(object).toJson(QJsonDocument::Compact);
        const uint32_t size = static_cast<uint32_t>(payload.size());
        QByteArray frame;
        frame.append(reinterpret_cast<const char*>(&size), sizeof(size));
        frame.append(payload);
        return writeAll(fd, frame);
    }

    bool nativeHandshake(int fd, const QByteArray& key, const QString& extensionId, bool* retry)
    {
        *retry = false;
        LineReader reader(fd);
        QByteArray line;
        const auto challengeStatus = reader.read(MAX_MESSAGE, CHROME_HANDSHAKE_MS, &line);
        if (challengeStatus != LineStatus::Ok) {
            *retry = challengeStatus == LineStatus::Timeout;
            return false;
        }
        QJsonParseError parseError;
        QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            return false;
        }
        const QJsonValue challengeValue = document.object().value(QStringLiteral("challenge"));
        if (!challengeValue.isString() || challengeValue.toString().size() != 64) {
            return false;
        }
        const QByteArray nonce = challengeValue.toString().toLatin1();
        const QJsonObject proof{{QStringLiteral("proof"), QString::fromLatin1(bridgeProof(key, nonce))},
                                {QStringLiteral("extension_id"), extensionId}};
        if (!sendAll(fd, jsonLine(proof), CHROME_HANDSHAKE_MS)) {
            return false;
        }
        const auto pairedStatus = reader.read(MAX_MESSAGE, CHROME_HANDSHAKE_MS, &line);
        if (pairedStatus != LineStatus::Ok) {
            *retry = pairedStatus == LineStatus::Timeout;
            return false;
        }
        document = QJsonDocument::fromJson(line, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            return false;
        }
        const QJsonObject paired = document.object();
        return paired.size() == 1 && paired.value(QStringLiteral("paired")).isBool()
            && paired.value(QStringLiteral("paired")).toBool();
    }

    int relayNativeBridge(int fd)
    {
        LineReader reader(fd);
        for (;;) {
            if (g_stop) {
                return 2;
            }
            struct pollfd fds[2] = {{0, POLLIN, 0}, {fd, POLLIN, 0}};
            const int ready = ::poll(fds, 2, 250);
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return 1;
            }
            if (ready == 0) {
                continue;
            }

            if (fds[0].revents & (POLLERR | POLLNVAL)) {
                return 0;
            }
            if ((fds[0].revents & POLLHUP) && !(fds[0].revents & POLLIN)) {
                return 0;
            }
            if (fds[1].revents & (POLLERR | POLLNVAL)) {
                return 1;
            }
            if ((fds[1].revents & POLLHUP) && !(fds[1].revents & POLLIN)) {
                return 1;
            }

            if (fds[0].revents & POLLIN) {
                QJsonObject message;
                if (!readNativeFrame(0, &message, CLIENT_TIMEOUT_MS)) {
                    return 0;
                }
                if (!sendAll(fd, jsonLine(message), CLIENT_TIMEOUT_MS)) {
                    return 1;
                }
            }
            if (fds[1].revents & POLLIN) {
                QByteArray line;
                if (reader.read(MAX_MESSAGE, CLIENT_TIMEOUT_MS, &line) != LineStatus::Ok) {
                    return 1;
                }
                QJsonParseError parseError;
                const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
                if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
                    return 1;
                }
                if (!writeNativeFrame(1, document.object())) {
                    return 0;
                }
            }
        }
    }
} // namespace

int runMacBroker(VaultCollection& vaults,
                 const QByteArray& configBytes,
                 const QByteArray& pairKey,
                 const QString& expectedExtensionId,
                 const QString& logPath)
{
    g_stop = 0;
    try {
        if (pairKey.size() != 32 || !validExtensionId(expectedExtensionId)) {
            fail("chrome_pairing_required");
        }
        const QHash<QString, BrokerSite> sites = loadSites(configBytes);
        const QString directory = runtimeDirectory();

        ActiveLock lock;
        if (!lock.acquire(directory + QStringLiteral("/active.lock"))) {
            fail("task_already_active");
        }
        EventLog log;
        if (!log.open(logPath)) {
            return 1;
        }
        SignalGuard stopGuard;

        UnixListener chromeListener;
        UnixListener controlListener;
        if (!chromeListener.open(directory + QStringLiteral("/chrome.sock"))
            || !controlListener.open(directory + QStringLiteral("/request.sock"))) {
            fail("runtime_unavailable");
        }
        QHash<QString, BrokerSite> mutableSites = sites;
        ChromeBridge chrome(chromeListener, pairKey, expectedExtensionId);
        Context context{vaults, mutableSites, chrome};

        std::fputs("KDBX task ready.\n", stdout);
        std::fflush(stdout);
        return serve(context, controlListener, log);
    } catch (const BrokerFailure&) {
        return 1;
    } catch (...) {
        return 1;
    }
}

bool validMacConfiguration(const QByteArray& configBytes)
{
    try {
        (void)loadSites(configBytes);
        return true;
    } catch (...) {
        return false;
    }
}

int runMacExtensionReload(const QString& pairKeyPath, const QString& extensionId,
                          const QString& expectedVersion)
{
    g_stop = 0;
    QJsonObject reply;
    try {
        static const QRegularExpression versionPattern(QStringLiteral("\\A[0-9]{1,5}(?:\\.[0-9]{1,5}){0,3}\\z"));
        if (!versionPattern.match(expectedVersion).hasMatch()) fail("invalid_extension_version");
        QByteArray key;
        WipeBytes wipe(&key);
        if (!validExtensionId(extensionId) || !readPairKey(pairKeyPath, &key)) fail("chrome_pairing_required");
        const QString directory = runtimeDirectory();
        ActiveLock lock;
        if (!lock.acquire(directory + QStringLiteral("/active.lock"))) fail("task_already_active");
        SignalGuard stopGuard;
        UnixListener listener;
        if (!listener.open(directory + QStringLiteral("/chrome.sock"))) fail("runtime_unavailable");
        ChromeBridge chrome(listener, key, extensionId);
        reply = chrome.reloadExtension(expectedVersion);
    } catch (const BrokerFailure& error) {
        reply = QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), error.code}};
    } catch (...) {
        reply = QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), QStringLiteral("chrome_bridge_unavailable")}};
    }
    std::puts(QJsonDocument(reply).toJson(QJsonDocument::Compact).constData());
    return reply.value(QStringLiteral("ok")).toBool() ? 0 : 1;
}

int runMacNativeHost(const QString& pairKeyPath, const QString& extensionId, const QString& origin)
{
    g_stop = 0;
    try {
        if (!validExtensionId(extensionId)
            || origin != QStringLiteral("chrome-extension://%1/").arg(extensionId)) {
            return 1;
        }
        if (!signedChromeParent(::getpid())) {
            return 1;
        }
        QByteArray key;
        WipeBytes keyWipe(&key);
        if (!readPairKey(pairKeyPath, &key)) {
            return 1;
        }
        const QString socketPath = runtimeDirectory() + QStringLiteral("/chrome.sock");
        for (;;) {
            if (g_stop) {
                return 0;
            }
            const int fd = connectUnixSocket(socketPath, 1000);
            if (fd < 0) {
                struct pollfd input = {0, POLLIN, 0};
                const int ready = ::poll(&input, 1, 1000);
                if (ready > 0 && (input.revents & (POLLHUP | POLLERR | POLLNVAL))) {
                    return 0;
                }
                sleepMs(200);
                continue;
            }
            bool retry = false;
            if (!nativeHandshake(fd, key, extensionId, &retry)) {
                ::close(fd);
                if (!retry) return 1;
                sleepMs(200);
                continue;
            }
            const int reason = relayNativeBridge(fd);
            ::close(fd);
            // A new native port launches the current installed binary after an upgrade.
            return reason == 2 ? 1 : 0;
        }
    } catch (...) {
        return 1;
    }
}

#endif // Q_OS_MACOS
