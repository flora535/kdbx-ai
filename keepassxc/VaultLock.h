#pragma once
#include <QFile>
#include <QFileInfo>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

// Same persistent inode and flock protocol as connector_store._lock. Never
// unlink the lock file: a second writer could otherwise lock a different inode.
class VaultLock {
    int fd = -1;
public:
    VaultLock(const VaultLock&) = delete;
    VaultLock& operator=(const VaultLock&) = delete;
    explicit VaultLock(const QString& path) {
        const QFileInfo vault(path);
        if (vault.isSymLink()) return;
        const auto name = QFile::encodeName(vault.absolutePath() + "/." + vault.fileName() + ".lock");
        const int handle = ::open(name.constData(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
        if (handle < 0) return;
        struct stat info{}, owner{};
        if (::fstat(handle, &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1
            || (info.st_mode & 0022) || (::geteuid() && info.st_uid != ::geteuid())
            || ::flock(handle, LOCK_EX | LOCK_NB)) {
            ::close(handle);
            return;
        }
        if (!::geteuid() && !::lstat(QFile::encodeName(path).constData(), &owner)
            && S_ISREG(owner.st_mode) && ::fchown(handle, owner.st_uid, owner.st_gid)) {
            ::close(handle);
            return;
        }
        fd = handle;
    }
    ~VaultLock() { if (fd >= 0) ::close(fd); }
    bool acquired() const { return fd >= 0; }
};

inline bool syncVaultDirectory(const QString& path) {
    const int dir = ::open(QFile::encodeName(QFileInfo(path).absolutePath()).constData(), O_RDONLY | O_CLOEXEC);
    if (dir < 0) return false;
    const bool ok = ::fsync(dir) == 0;
    ::close(dir);
    return ok;
}
