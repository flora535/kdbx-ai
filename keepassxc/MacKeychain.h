#pragma once
#include <QtGlobal>

// Returns -1 when argv is not a Mac broker/enrollment command.
int runMacCommand(int argc, char** argv);

#ifdef Q_OS_MACOS
#include <Security/Security.h>
#include <QByteArray>
#include <QJsonObject>
#include <QString>

QString macKeychainUnavailable(SecKeychainRef keychain = nullptr);
QByteArray macGrantAccount(const QString& vault);
bool loadMacPassword(const QByteArray& account, const QByteArray& policy, QString* password,
                     QString* error, SecKeychainRef keychain = nullptr);
bool storeMacPassword(const QByteArray& account, const QByteArray& policy, const QString& password,
                      SecKeychainRef keychain = nullptr, bool refreshAccess = true);
QJsonObject changeMacPassword(const QString& vault, SecKeychainRef keychain = nullptr);
#endif
