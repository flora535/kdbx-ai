/*
 * kdbx-ai native macOS broker.
 *
 * This header is intentionally small: the parent owns unlocking, Keychain
 * access and build integration. The broker receives independent vault sessions
 * plus immutable configuration and pairing bytes.
 */

#ifndef KDBX_AI_MAC_BROKER_H
#define KDBX_AI_MAC_BROKER_H

#include <QByteArray>
#include <QString>
#include <QtGlobal>

class ChildSession;
class VaultCollection;

#if defined(Q_OS_MACOS)
int runMacBroker(VaultCollection& vaults,
                 const QByteArray& configBytes,
                 const QByteArray& pairKey,
                 const QString& expectedExtensionId,
                 const QString& logPath);

bool validMacConfiguration(const QByteArray& configBytes);

int runMacExtensionReload(const QString& pairKeyPath,
                          const QString& extensionId,
                          const QString& expectedVersion);

int runMacNativeHost(const QString& pairKeyPath,
                     const QString& extensionId,
                     const QString& origin);
#endif

#endif // KDBX_AI_MAC_BROKER_H
