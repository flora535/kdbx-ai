/*
 * kdbx-ai child session.
 *
 * The child exposes a deliberately small, fixed operation set over a private
 * newline-framed JSON pipe.  It reuses KeePassXC's Database, KDBX readers and
 * writers, Entry reference resolution, TOTP parser/generator and password
 * generator.  Private values never cross the management endpoint.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#ifndef KDBX_AI_CHILD_SESSION_H
#define KDBX_AI_CHILD_SESSION_H

#include <QByteArray>
#include <QJsonObject>
#include <QSharedPointer>
#include <QString>
#include <QUuid>
#include <functional>

class Database;
class Entry;

class ChildSession
{
public:
    using CredentialSource = std::function<bool(QString*, QString*)>;
    explicit ChildSession(const QString& vaultPath, CredentialSource credentialSource = {});

    // Returns the response object.  Sets *shouldExit for the close operation.
    QJsonObject handle(const QJsonObject& request, bool* shouldExit);

    static bool validManagement(const QJsonObject& args);
    enum class BrowserPhase { Inspect, Submit, Finish };
    QJsonObject browserOperation(const QString& operationId, const QString& entryId, const QString& mode, BrowserPhase phase);
    QJsonObject ownerAction(const QString& action, const QString& id, const QString& value, const QString& field);
    bool available() const { return !m_database.isNull(); }
private:
    static bool hasUnsettledOperation(const Entry* entry);
    QJsonObject manage(const QJsonObject& args);
    QJsonObject unlock(const QJsonObject& request);
    QJsonObject entries(const QJsonObject& request);
    QJsonObject login(const QJsonObject& request);
    QJsonObject totp(const QJsonObject& request);
    QJsonObject connectorConfig(const QJsonObject& request);
    bool refresh(QString* error);
    QJsonObject create(const QJsonObject& request);
    QJsonObject writeUrl(const QJsonObject& request);

    Entry* findUniqueEntry(const QUuid& uuid, QString* error) const;
    bool entryUuidExists(const QUuid& uuid) const;

    bool backupEncrypted(QString* error);
    bool saveWithGuards(QString* error);
    bool fileDigest(QByteArray* digest) const;
    void rollbackCreatedEntry(Entry* entry);

    QString m_vaultPath;
    QSharedPointer<Database> m_database;
    QByteArray m_fileDigest;
    bool m_credentialAttempted = false;
    CredentialSource m_credentialSource;
};

#endif // KDBX_AI_CHILD_SESSION_H
