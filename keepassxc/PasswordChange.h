#pragma once
#include <QJsonObject>
#include <QString>
#include <functional>

using CredentialWriter = std::function<bool(const QString&)>;

// Owner-only terminal operation; deliberately absent from the child IPC protocol.
QJsonObject changeMasterPassword(const QString& path, const CredentialWriter& saveCredential = {});
QJsonObject createMasterVault(const QString& path, const CredentialWriter& saveCredential = {});
int runLinuxPasswordCommand(int argc, char** argv);

bool promptVaultValue(const char* label, QString& result);
