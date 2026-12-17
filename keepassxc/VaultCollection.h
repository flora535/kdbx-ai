#pragma once
#include "ChildSession.h"
#include <QJsonArray>
#include <memory>
#include <chrono>
#include <vector>

// Each registered path has its own credential source and decrypted database.
class VaultCollection {
public:
    using Factory = std::function<ChildSession::CredentialSource(const QString&, const QString&)>;
    VaultCollection(const QJsonArray& records, Factory factory);
    bool valid() const { return m_valid; }
    // Only called between requests, never while a browser job borrows a session.
    using Clock = std::chrono::steady_clock;
    void releaseAll();
    QJsonObject manage(const QString& id, const QJsonObject& args);
    void expireIdle(Clock::time_point now = Clock::now());
    void beginRequest();
    QJsonObject status();
    QJsonObject entries(const QString& query, int offset, const QString& selected = {}, const QString& snapshot = {});
    ChildSession* session(const QString& id);
private:
    struct Slot {
        QString id, name, path, error;
        std::unique_ptr<ChildSession> child;
        bool attempted = false;
        Clock::time_point lastUse{};
    };
    void open(Slot& slot, bool touch = true);
    void release(Slot& slot);
    Factory m_factory;
    std::vector<Slot> m_slots;
    bool m_valid = true;
    QString m_epoch = QUuid::createUuid().toString();
};
