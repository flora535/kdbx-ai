/*
 * kdbx-ai inherited file-descriptor credential source.
 *
 * Production Linux has no interactive GUI.  The parent writes the master
 * password to a dedicated inherited pipe and names the read descriptor with
 * KDBX_AI_UNLOCK_FD.  This module reads that descriptor once, enforces a hard
 * byte limit, closes it, and wipes the raw bytes.  It never logs or returns
 * credential data in an error message.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#ifndef KDBX_AI_UNLOCK_FD_H
#define KDBX_AI_UNLOCK_FD_H

#include <QString>

namespace UnlockFd
{
    // Upper bound for the complete descriptor payload, including an optional
    // trailing newline.  The interactive dialog limits entry to 4096
    // characters; 16 KiB covers that in UTF-8 without allowing unbounded reads.
    constexpr int MAX_BYTES = 16 * 1024;

    // Fixed public error strings.  They must never contain descriptor data,
    // the descriptor number, a path, or an upstream exception message.
    constexpr const char* UNAVAILABLE = "unlock credential unavailable";
    constexpr const char* INVALID = "unlock credential invalid";

    /*
     * Reads and consumes KDBX_AI_UNLOCK_FD.
     *
     * The descriptor number must be a plain decimal integer greater than
     * stderr.  The descriptor must be readable and must refer to a pipe,
     * socket or regular file; terminals and other character devices are
     * rejected.  Reads are limited to MAX_BYTES and a stalled writer is
     * bounded by a short poll timeout.
     *
     * The payload is exact UTF-8 bytes.  A single trailing LF (or CRLF) is
     * treated as framing and removed so `printf '%s\n'` style parents work;
     * append an extra LF when the password itself ends with one.
     *
     * On success, password receives the value and the caller must wipe it
     * after key derivation.  On failure, password is cleared and error is one
     * of the fixed strings above.
     */
    bool readPassword(QString* password, QString* error);
} // namespace UnlockFd

#endif // KDBX_AI_UNLOCK_FD_H
