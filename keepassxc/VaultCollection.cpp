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

VaultCollection::VaultCollection(const QJsonArray& records, Factory factory) {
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
        m_slots.push_back({id, name, path, {}, std::make_unique<ChildSession>(path, factory(path, id)), false});
    }
}

void VaultCollection::open(Slot& slot) {
    if (slot.attempted) return;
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
        open(slot);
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
