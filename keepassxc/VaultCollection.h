#pragma once
#include "ChildSession.h"
#include <QJsonArray>
#include <memory>
#include <vector>

// Each registered path has its own credential source and decrypted database.
class VaultCollection {
public:
    using Factory = std::function<ChildSession::CredentialSource(const QString&, const QString&)>;
    VaultCollection(const QJsonArray& records, Factory factory);
    bool valid() const { return m_valid; }
    QJsonObject status();
    QJsonObject entries(const QString& query, int offset, const QString& selected = {}, const QString& snapshot = {});
    ChildSession* session(const QString& id);
private:
    struct Slot {
        QString id, name, path, error;
        std::unique_ptr<ChildSession> child;
        bool attempted = false;
    };
    void open(Slot& slot);
    std::vector<Slot> m_slots;
    bool m_valid = true;
    QString m_epoch = QUuid::createUuid().toString();
};
