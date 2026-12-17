#include "VaultCollection.h"
#include <QDir>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>

namespace {
QJsonObject failure(const char* code) {
    return {{QStringLiteral("ok"), false}, {QStringLiteral("error"), QString::fromLatin1(code)}};
}
}

VaultCollection::VaultCollection(const QJsonArray& records, Factory factory) : m_factory(std::move(factory)) {
    QSet<QString> ids, paths;
    static const QRegularExpression pattern(QStringLiteral("\\A[a-f0-9]{32}\\z"));
    if (records.isEmpty() || records.size() > 64) { m_valid = false; return; }
    for (const auto& value : records) {
        const auto row = value.toObject();
        const QString id = row.value(QStringLiteral("id")).toString();
        const QString name = row.value(QStringLiteral("name")).toString();
        const QString path = row.value(QStringLiteral("path")).toString();
        const auto canonical = QFileInfo(path).canonicalFilePath();
        const QString identity = canonical.isEmpty() ? QDir::cleanPath(path) : canonical;
        bool controls = false;
        for (const auto c : name) controls |= c.category() == QChar::Other_Control;
        if (row.size() != 3 || !pattern.match(id).hasMatch() || ids.contains(id)
            || paths.contains(identity) || !QDir::isAbsolutePath(path)
            || name.isEmpty() || name.size() > 128 || controls) {
            m_valid = false; m_slots.clear(); return;
        }
        ids.insert(id); paths.insert(identity);
        m_slots.push_back({id, name, path, {}, nullptr, false});
    }
}

void VaultCollection::release(Slot& slot) {
    slot.child.reset();
    slot.error.clear();
    slot.attempted = false;
    m_epoch = QUuid::createUuid().toString();
}

void VaultCollection::releaseAll() {
    for (auto& slot : m_slots) if (slot.attempted) release(slot);
}

void VaultCollection::expireIdle(Clock::time_point now) {
    for (auto& slot : m_slots)
        if (slot.attempted && now - slot.lastUse >= std::chrono::minutes(5)) release(slot);
}

void VaultCollection::beginRequest() {
    // A previous failure is not a permanent denial. Retry only on a new request.
    for (auto& slot : m_slots) if (!slot.error.isEmpty() || (slot.child && !slot.child->available())) {
        slot.child.reset();
        slot.error.clear();
        slot.attempted = false;
    }
}

void VaultCollection::open(Slot& slot, bool touch) {
    if (touch || !slot.attempted) slot.lastUse = Clock::now();
    if (slot.attempted) return;
    slot.child = std::make_unique<ChildSession>(slot.path, m_factory(slot.path, slot.id));
    slot.attempted = true;
    bool exit = false;
    const auto reply = slot.child->handle({{QStringLiteral("op"), QStringLiteral("unlock")}}, &exit);
    if (!reply.value(QStringLiteral("ok")).toBool()) slot.error = QStringLiteral("vault_unavailable");
}

ChildSession* VaultCollection::session(const QString& id) {
    if (!m_valid) return nullptr;
    for (auto& slot : m_slots) if (slot.id == id) {
        open(slot);
        return slot.error.isEmpty() ? slot.child.get() : nullptr;
    }
    return nullptr;
}

QJsonObject VaultCollection::status() {
    if (!m_valid) return failure("invalid_vault_registry");
    QJsonArray vaults;
    int ready = 0;
    for (auto& slot : m_slots) {
        open(slot, false);
        ready += slot.error.isEmpty();
        QJsonObject row{{QStringLiteral("id"), slot.id}, {QStringLiteral("name"), slot.name},
            {QStringLiteral("status"), slot.error.isEmpty() ? QStringLiteral("ready") : QStringLiteral("unavailable")}};
        if (!slot.error.isEmpty()) row.insert(QStringLiteral("error"), slot.error);
        vaults.append(row);
    }
    return {{QStringLiteral("ok"), true}, {QStringLiteral("status"), ready ? QStringLiteral("ready") : QStringLiteral("locked")},
        {QStringLiteral("vaults"), vaults}};
}

QJsonObject VaultCollection::entries(const QString& query, int offset, const QString& selected, const QString& snapshot) {
    if (!m_valid) return failure("invalid_vault_registry");
    if (query.toUtf8().size() > 1024 || query.contains(QChar(0)) || offset < 0 || offset > 1000000) return failure("invalid_query");
    QJsonArray rows, unavailable;
    int seen = 0, bytes = 0;
    int available = 0;
    for (auto& slot : m_slots) {
        if (!selected.isEmpty() && slot.id != selected) continue;
        open(slot);
        if (slot.error.isEmpty()) ++available;
        else unavailable.append(QJsonObject{{QStringLiteral("id"), slot.id}, {QStringLiteral("name"), slot.name},
            {QStringLiteral("error"), slot.error}});
    }
    QJsonArray revisions;
    for (const auto& slot : m_slots) {
        if (!selected.isEmpty() && slot.id != selected) continue;
        const QFileInfo info(slot.path);
        revisions.append(QJsonObject{{"id", slot.id}, {"error", slot.error},
            {"modified", QString::number(info.lastModified().toMSecsSinceEpoch())}, {"size", QString::number(info.size())}});
    }
    const QByteArray revision = QJsonDocument(QJsonObject{{"epoch", m_epoch}, {"query", query},
        {"selected", selected}, {"revisions", revisions}}).toJson(QJsonDocument::Compact);
    const QString token = QString::fromLatin1(QCryptographicHash::hash(revision, QCryptographicHash::Sha256).toHex());
    if (offset > 0 && snapshot != token) return failure("search_changed_retry_from_start");
    bool found = selected.isEmpty(), more = false;
    for (auto& slot : m_slots) {
        if (!selected.isEmpty() && slot.id != selected) continue;
        found = true; open(slot);
        if (!slot.error.isEmpty()) continue;
        // Page through one database at a time; never materialize all metadata.
        int local = 0;
        do {
            bool exit = false;
            const auto page = slot.child->handle({{QStringLiteral("op"), QStringLiteral("entries")},
                {QStringLiteral("query"), query}, {QStringLiteral("offset"), local}}, &exit);
            if (!page.value(QStringLiteral("ok")).toBool()) {
                slot.error = QStringLiteral("vault_unavailable");
                --available;
                unavailable.append(QJsonObject{{QStringLiteral("id"), slot.id}, {QStringLiteral("name"), slot.name},
                    {QStringLiteral("error"), QStringLiteral("vault_unavailable")}});
                return entries(query, offset, selected, snapshot);
            }
            for (const auto& value : page.value(QStringLiteral("entries")).toArray()) {
                if (seen++ < offset) continue;
                auto row = value.toObject();
                row.insert(QStringLiteral("vault_id"), slot.id);
                row.insert(QStringLiteral("vault_name"), slot.name);
                const int size = QJsonDocument(row).toJson(QJsonDocument::Compact).size();
                if (size > 32768) return failure("entry_metadata_too_large");
                if (rows.size() >= 20 || bytes + size > 32768) { more = true; break; }
                rows.append(row); bytes += size;
            }
            if (more || page.value(QStringLiteral("next_offset")).isNull()) break;
            local = page.value(QStringLiteral("next_offset")).toInt();
        } while (true);
        if (more) break;
    }
    if (!found) return failure("unknown_vault");
    if (!available) {
        auto result = failure("vault_unavailable");
        result.insert(QStringLiteral("unavailable_vaults"), unavailable);
        return result;
    }
    return {{QStringLiteral("ok"), true}, {QStringLiteral("status"), QStringLiteral("listed")},
        {QStringLiteral("entries"), rows}, {QStringLiteral("snapshot"), token}, {QStringLiteral("partial"), !unavailable.isEmpty()},
        {QStringLiteral("unavailable_vaults"), unavailable},
        {QStringLiteral("next_offset"), more ? QJsonValue(offset + rows.size()) : QJsonValue(QJsonValue::Null)}};
}

QJsonObject VaultCollection::manage(const QString& id, const QJsonObject& args) {
    if (!m_valid) return failure("invalid_vault_registry");
    for (auto& slot : m_slots) if (slot.id == id) {
        if (args.value("action") == "close" && args.size() == 1) {
            release(slot);
            return {{"ok",true}, {"vault_id",id}, {"status","closed"}};
        }
        open(slot);
        if (!slot.error.isEmpty()) return failure("vault_unavailable");
        bool exit = false;
        auto result = slot.child->handle({{"op","manage"}, {"args", args}}, &exit);
        if (args.contains("request_id")) m_epoch = QUuid::createUuid().toString();
        result.insert("vault_id", id);
        return result;
    }
    return failure("unknown_vault");
}
