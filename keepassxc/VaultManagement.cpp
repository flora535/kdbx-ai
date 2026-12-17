#include "ChildSession.h"
#include "VaultLock.h"
#include "core/Tools.h"
#include <algorithm>
#include <QMap>
#include <QScopedPointer>
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/PasswordGenerator.h"
#include "core/PassphraseGenerator.h"
#include "core/Totp.h"
#include "core/PasswordHealth.h"
#include "crypto/kdf/Kdf.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QUrl>

// Explicit reference keeps the embedded word list in static builds.
static bool registerWords() {
    Q_INIT_RESOURCE(words);
    return true;
}

namespace {
QJsonObject reject(const QString& reason = QStringLiteral("invalid_request")) {
    return {{"ok", false}, {"error", reason}};
}

QString digest(const QJsonObject& fields) {
    return QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(fields).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
}

bool validId(const QString& s) {
    static const QRegularExpression re("\\A[0-9a-f]{32}\\z");
    return re.match(s).hasMatch() && s != QString(32, '0');
}

bool inside(const Group* item, const Group* ancestor) {
    for (; item; item = item->parentGroup()) if (item == ancestor) return true;
    return false;
}

QString originOf(const QString& value) {
    const QUrl url(value, QUrl::StrictMode);
    if (!url.isValid() || !url.userInfo().isEmpty() || url.host().isEmpty()
        || (url.scheme() != "https" && !(url.scheme() == "http" &&
            (url.host() == "localhost" || url.host() == "127.0.0.1")))) return {};
    return url.adjusted(QUrl::RemovePath | QUrl::RemoveQuery | QUrl::RemoveFragment).toString(QUrl::FullyEncoded);
}

const QString activeKey = QStringLiteral("KDA.Active");
const QString candidateKey = QStringLiteral("KDA.Candidate");
const QString recordPrefix = QStringLiteral("KDA.Operation.");
const QString receiptPrefix = QStringLiteral("KDA.Receipt.");

QJsonObject record(CustomData* data, const QString& key) {
    return QJsonDocument::fromJson(data->value(key).toUtf8()).object();
}

void store(CustomData* data, const QString& key, const QJsonObject& object) {
    data->set(key, QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact)));
}

QString binding(const Entry* entry) {
    // Only stored inside encrypted KDBX metadata. Never part of the public receipt.
    return digest({{"id", entry->uuidToHex()}, {"url", entry->url()}, {"user", entry->username()},
                   {"current", entry->password()}, {"candidate", entry->attributes()->value(candidateKey)}});
}

bool pending(const Entry* e) {
    return e->customData()->contains(activeKey) || e->attributes()->hasKey(candidateKey);
}

QJsonObject publicItem(const Entry* e) {
    return {{"id", e->uuidToHex()}, {"group", e->group()->uuidToHex()},
            {"title", e->attributes()->isProtected(EntryAttributes::TitleKey) ? QString() : e->title()},
            {"domain", e->attributes()->isProtected(EntryAttributes::URLKey) ? QString() : QUrl(e->url()).host()},
            {"tags", e->tags()}, {"expired", e->isExpired()}, {"has_otp", e->hasTotp()},
            {"previous_password_available", e->attributes()->isProtected("KDA.Previous")},
            {"history_count", e->historyItems().size()}};
}

QJsonObject publicOperation(const QJsonObject& op) {
    return {{"operation", op.value("operation")}, {"id", op.value("id")},
            {"state", op.value("state")}, {"mode", op.value("mode")}};
}

bool safeText(const QJsonValue& value, int max, bool empty = false) {
    static const QRegularExpression control("[\\x00-\\x1f\\x7f]");
    const auto s = value.toString();
    return value.isString() && (empty || !s.trimmed().isEmpty()) && s.toUtf8().size() <= max
        && !control.match(s).hasMatch() && !s.contains('{');
}

QString generate(const QJsonObject& args) {
    if (args.contains("words")) {
        const int words = args.value("words").toInt();
        const auto separator = args.value("separator").toString("-");
        if (words < 7 || words > 16 || separator.size() > 4 || args.contains("length")
            || args.contains("exclude") || args.contains("symbols")) return {};
        static const bool initialized = registerWords();
        Q_UNUSED(initialized)
        PassphraseGenerator phrase;
        phrase.setWordCount(words);
        phrase.setWordSeparator(separator);
        return phrase.isWordListValid() ? phrase.generatePassphrase() : QString();
    }
    if (args.contains("separator")) return {};
    PasswordGenerator gen;
    const int length = args.value("length").toInt(32);
    if (length < 20 || length > 128) return {};
    gen.setLength(length);
    if (args.value("symbols").toBool())
        gen.setCharClasses(PasswordGenerator::DefaultCharset | PasswordGenerator::SpecialCharacters);
    gen.setExcludedCharacterSet(args.value("exclude").toString());
    if (!gen.isValid()) return {};
    const auto result = gen.generatePassword();
    if (result.size() != length || !result.contains(QRegularExpression("[a-z]"))
        || !result.contains(QRegularExpression("[A-Z]")) || !result.contains(QRegularExpression("[0-9]"))
        || (args.value("symbols").toBool() && !result.contains(QRegularExpression("[^A-Za-z0-9]")))) return {};
    return result;
}

void keepVersion(Entry* e) {
    // copyDataFrom alone does not trigger endUpdate's change tracking.
    e->addHistoryItem(e->clone(Entry::CloneFlags()));
    e->truncateHistory();
}
}

bool ChildSession::hasUnsettledOperation(const Entry* entry) {
    return pending(entry) || entry->customData()->contains("KDA.Rejected");
}

bool ChildSession::validManagement(const QJsonObject& args)
{
    const QString action = args.value("action").toString();
    static const QMap<QString, QStringList> fields{
        {"info", {}}, {"verify", {}}, {"backup", {}}, {"groups", {"offset"}},
        {"list", {"group", "tag", "expired", "offset"}}, {"trash", {"offset"}},
        {"show", {"id"}}, {"history", {"id", "offset"}}, {"health", {"offset"}},
        {"operations", {"offset"}}, {"operation", {"operation"}},
        {"mkdir", {"group","title"}}, {"move-group", {"id","group"}}, {"rename-group", {"id","title"}},
        {"rmdir", {"id"}}, {"restore-group", {"id","group"}},
        {"add", {"group","title","username","url","tags","expires","length","symbols","exclude","words","separator"}},
        {"edit", {"id","title","username","tags","expires"}},
        {"move", {"id","group"}}, {"remove", {"id"}}, {"restore", {"id","group"}},
        {"revert", {"id","index"}}, {"restore-password", {"id"}},
        {"prepare-register", {"group","title","username","url","length","symbols","exclude","words","separator"}},
        {"prepare-change", {"id","length","symbols","exclude","words","separator"}},
        {"confirm", {"operation"}}, {"reject", {"operation"}}
    };
    static const QSet<QString> reads{"info","verify","groups","list","trash","show","history","health","operations","operation"};
    const bool write = !reads.contains(action);
    const auto requestId = args.value("request_id").toString();
    if (!fields.contains(action) || (write && !validId(requestId))) return false;
    for (auto it = args.begin(); it != args.end(); ++it) {
        const auto& key = it.key();
        if (key == "action" || key == "version" || (write && key == "request_id")) continue;
        if (!fields.value(action).contains(key)) return false;
        if (key == "id" || key == "group" || key == "operation") {
            if (!validId(it.value().toString())) return false;
        } else if (key == "symbols" || key == "expired") {
            if (!it.value().isBool()) return false;
        } else if (key == "offset" || key == "length" || key == "words" || key == "index") {
            if (it.value().toInt(-1) < 0 || it.value().toInt() > 1000000) return false;
        } else if (!safeText(it.value(), key == "exclude" ? 32 : 1024, key == "tags" || key == "expires")) return false;
    }
    static const QRegularExpression revision("\\A[0-9a-f]{64}\\z");
    if ((write || args.contains("version") || args.value("offset").toInt() > 0)
        && !revision.match(args.value("version").toString()).hasMatch()) return false;
    if (action == "edit" && !args.contains("title") && !args.contains("username")
        && !args.contains("tags") && !args.contains("expires")) return false;
    return true;
}

QJsonObject ChildSession::manage(const QJsonObject& args)
{
    if (!validManagement(args)) return reject();
    if (!m_database) return reject("vault_unavailable");
    QString error;
    if (!refresh(&error)) return reject(error);
    const auto action = args.value("action").toString();
    const auto requestId = args.value("request_id").toString();
    const bool write = !requestId.isEmpty();
    auto* root = m_database->rootGroup();
    auto* meta = m_database->metadata();
    auto* data = meta->customData();
    auto* bin = meta->recycleBin();
    const auto id = args.value("id").toString();
    const auto group = args.value("group").toString();
    const auto version = QString::fromLatin1(m_fileDigest.toHex());
    const auto receipt = receiptPrefix + requestId;
    if (write && data->contains(receipt)) {
        const auto prior = record(data, receipt);
        if (prior.value("digest").toString() != digest(args)) return reject("request_conflict");
        auto result = prior.value("result").toObject();
        result.insert("version", version);
        result.insert("replayed", true);
        return result;
    }
    if (args.contains("version") && args.value("version").toString() != version) return reject("version_conflict");
    QJsonObject out{{"ok", true}, {"version", version}};
    QMap<QString,Group*> groups;
    QMap<QString,Entry*> entries;
    for (auto* g : root->groupsRecursive(true)) {
        if (groups.contains(g->uuidToHex())) return reject("ambiguous_group");
        groups.insert(g->uuidToHex(), g);
        for (auto* e : g->entries()) {
            if (entries.contains(e->uuidToHex())) return reject("ambiguous_entry");
            entries.insert(e->uuidToHex(), e);
        }
    }
    auto* target = groups.value(group);
    if (!group.isEmpty() && (!target || inside(target, bin))) return reject("invalid_group");
    auto* entry = entries.value(id);
    auto* folder = groups.value(id);
    if (action == "info" || action == "verify") {
        if (action == "verify") {
            Database check;
            if (!check.open(m_vaultPath, m_database->key(), &error)) return reject("vault_verification_failed");
            QByteArray after;
            if (!fileDigest(&after) || after != m_fileDigest) return reject("version_conflict");
        }
        out.insert("root", root->uuidToHex());
        out.insert("format_version", int(m_database->formatVersion()));
        out.insert("cipher", m_database->cipher().toString(QUuid::Id128));
        if (const auto kdf = m_database->kdf()) {
            out.insert("kdf", kdf->uuid().toString(QUuid::Id128));
            out.insert("kdf_rounds", kdf->rounds());
        }
        out.insert("groups", groups.size());
        out.insert("entries", entries.size());
        out.insert("recycle_enabled", meta->recycleBinEnabled());
        out.insert("history_limit", meta->historyMaxItems());
        return out;
    }
    if (action == "backup") {
        VaultLock lock(m_vaultPath);
        if (!lock.acquired()) return reject("vault_busy");
        if (!backupEncrypted(&error)) return reject(error);
        out.insert("status", "backed_up");
        return out;
    }
    if (action == "show" || action == "history") {
        if (!entry || inside(entry->group(), bin) || !entry->group()->resolveSearchingEnabled()
            || pending(entry)) return reject("entry_unavailable");
        out.insert("entry", publicItem(entry));
        if (action == "show") return out;
    }
    const auto operationId = args.value("operation").toString();
    const auto operationKey = recordPrefix + operationId;
    auto operation = record(data, operationKey);
    if (action == "operation" || action == "confirm" || action == "reject") {
        if (operationId.isEmpty() || operation.isEmpty()) return reject("unknown_operation");
        out.insert("operation", publicOperation(operation));
        if (action == "operation") {
            const auto* current = entries.value(operation.value("id").toString());
            if ((operation.value("state") == "prepared" || operation.value("state") == "submitting"
                  || operation.value("state") == "pending")
                && (!current || operation.value("binding") != binding(current)
                    || current->customData()->value(activeKey) != operationId)) {
                operation.insert("state", "conflict");
                out.insert("operation", publicOperation(operation));
            }
            return out;
        }
    }
    if (!write) {
        QJsonArray rows;
        const int offset = args.value("offset").toInt();
        int seen = 0, bytes = 0;
        bool more = false;
        auto append = [&](const QJsonObject& row) {
            if (seen++ < offset || more) return;
            const auto size = QJsonDocument(row).toJson(QJsonDocument::Compact).size();
            if (size > 30000) { bytes = -1; more = true; return; }
            if (rows.size() >= 20 || bytes + size > 30000) { more = true; return; }
            bytes += size;
            rows.append(row);
        };
        if (action == "history") {
            int index = 0;
            for (auto* h : entry->historyItems())
                append({{"index", index++}, {"modified", h->timeInfo().lastModificationTime().toUTC().toString(Qt::ISODate)}});
        } else if (action == "operations") {
            auto keys = data->keys();
            std::sort(keys.begin(), keys.end());
            for (const auto& key : keys) if (key.startsWith(recordPrefix)) append(publicOperation(record(data, key)));
        } else {
            if (action == "groups" || action == "trash") {
                for (auto* g : groups) {
                    if (g == bin || inside(g, bin) != (action == "trash")) continue;
                    append({{"id", g->uuidToHex()}, {"name", g->name()}, {"type", "group"},
                            {"parent", g->parentGroup() ? g->parentGroup()->uuidToHex() : QString()}});
                }
            }
            QHash<QString,int> counts;
            if (action == "health") for (auto* e : entries) {
                if (!inside(e->group(), bin) && e->group()->resolveSearchingEnabled() && !pending(e)
                    && !e->password().isEmpty()) ++counts[e->password()];
            }
            if (action != "groups") for (auto* e : entries) {
                if (inside(e->group(), bin) != (action == "trash") || pending(e)
                    || (action != "trash" && (!e->group()->resolveSearchingEnabled()
                    || e->customData()->contains("KDA.Rejected")))) continue;
                if (action == "health") {
                    const bool weak = PasswordHealth(e->password()).quality() <= PasswordHealth::Quality::Weak;
                    const bool duplicate = counts.value(e->password()) > 1;
                    if (weak || duplicate || e->isExpired()) append({{"id",e->uuidToHex()},
                        {"weak",weak},{"duplicate",duplicate},{"expired",e->isExpired()}});
                } else {
                    if (target && e->group() != target) continue;
                    if (args.contains("expired") && args.value("expired").toBool() != e->isExpired()) continue;
                    if (args.contains("tag") && !e->tags().split(';').contains(args.value("tag").toString(), Qt::CaseInsensitive)) continue;
                    append(publicItem(e));
                }
            }
        }
        if (bytes < 0) return reject("entry_metadata_too_large");
        out.insert("items", rows);
        out.insert("next_offset", more ? QJsonValue(offset + rows.size()) : QJsonValue(QJsonValue::Null));
        return out;
    }

    const auto title = args.value("title").toString();
    const auto username = args.value("username").toString();
    const auto url = args.value("url").toString();
    const auto expires = args.value("expires").toString();
    const auto when = QDateTime::fromString(expires, Qt::ISODate);
    if (!expires.isEmpty() && (!when.isValid() || when.timeSpec() == Qt::LocalTime)) return reject();
    const bool newAccount = action == "prepare-register";
    const bool change = action == "prepare-change";
    const bool create = newAccount || action == "add";
    if (action == "mkdir" || action == "move-group" || action == "rename-group"
        || action == "rmdir" || action == "restore-group") {
        if (action != "mkdir" && (!folder || folder == root || inside(bin, folder))) return reject("invalid_group");
        if (action == "rmdir") {
            if (!meta->recycleBinEnabled()) return reject("recycle_disabled");
            if (inside(folder, bin)) return reject("already_recycled");
            const auto children = folder->entriesRecursive();
            for (auto* child : children) if (pending(child)) return reject("operation_pending");
            out.insert("affected_entries", children.size());
            m_database->recycleGroup(folder);
        } else {
            const bool restore = action == "restore-group";
            if (folder && inside(folder, bin) != restore) return reject("invalid_group");
            if (restore && !target) target = groups.value(
                folder->previousParentGroupUuid().toString(QUuid::Id128));
            if (action == "rename-group") target = folder->parentGroup();
            if (!target || inside(target, bin) || inside(target, folder)) return reject("invalid_group");
            const auto name = (action == "mkdir" || action == "rename-group") ? title : folder->name();
            if (name.isEmpty()) return reject();
            for (auto* sibling : target->children())
                if (sibling != folder && sibling->name() == name) return reject("duplicate_group");
            if (action == "mkdir") {
                folder = new Group();
                folder->setUuid(QUuid::createUuid());
            }
            if (action == "mkdir" || action == "rename-group") folder->setName(name);
            if (folder->parentGroup() != target) folder->setParent(target);
        }
        out.insert("id", folder->uuidToHex());
    } else if (action == "confirm" || action == "reject") {
        const bool accept = action == "confirm";
        const QString state = accept ? "confirmed" : "rejected";
        if (operation.value("state") == state) return out;
        if (operation.value("state") != "pending" && operation.value("state") != "submitting"
            && !(operation.value("state") == "prepared" && !accept)) return reject("operation_state_conflict");
        entry = entries.value(operation.value("id").toString());
        if (!entry || entry->customData()->value(activeKey) != operationId
            || inside(entry->group(), bin) || operation.value("binding") != binding(entry))
            return reject("operation_conflict");
        const auto candidate = entry->attributes()->value(candidateKey);
        if (candidate.isEmpty() || !entry->attributes()->isProtected(candidateKey)) return reject("operation_conflict");
        entry->customData()->remove(activeKey);
        entry->attributes()->remove(candidateKey);
        if (accept) {
            if (operation.value("mode") == "change") {
                keepVersion(entry);
                // Preserve the last working password even with history disabled.
                entry->attributes()->set("KDA.Previous", entry->password(), true);
            }
            entry->setPassword(candidate);
        } else {
            entry->attributes()->set("KDA.Rejected." + operationId, candidate, true);
            if (operation.value("mode") == "register") entry->customData()->set("KDA.Rejected", operationId);
        }
        operation.insert("state", state);
        store(data, operationKey, operation);
        out.insert("operation", publicOperation(operation));
    } else {
        if (!create && (!entry || pending(entry))) return reject("entry_unavailable");
        if (!create && inside(entry->group(), bin) != (action == "restore")) return reject("invalid_entry_state");
        if (create || change) {
            if (create && (!target || title.isEmpty() || username.isEmpty()
                || (!url.isEmpty() && originOf(url).isEmpty()) || (newAccount && url.isEmpty()))) return reject();
            if (change && (entry->isExpired() || entry->hasReferences() || entry->password().isEmpty()
                || entry->attributes()->isProtected(EntryAttributes::URLKey)
                || originOf(entry->url()).isEmpty())) return reject("invalid_entry_state");
            if (newAccount) for (const auto* other : entries) {
                if (!inside(other->group(), bin) && !other->customData()->contains("KDA.Rejected")
                    && originOf(other->url()) == originOf(url)
                    && other->username().compare(username, Qt::CaseInsensitive) == 0) return reject("duplicate_account");
            }
            QString secret = generate(args);
            if (secret.size() < 20) return reject("generation_failed");
            if (create) {
                entry = new Entry();
                entry->setUuid(QUuid::createUuid());
                entry->setTitle(title);
                entry->setUsername(username);
                entry->setUrl(url);
                entry->setGroup(target);
            }
            if (newAccount || change) {
                entry->attributes()->set(candidateKey, secret, true);
                entry->customData()->set(activeKey, requestId);
                operation = {{"operation", requestId}, {"mode", change ? "change" : "register"},
                             {"state", "prepared"}, {"id", entry->uuidToHex()}, {"binding", binding(entry)}};
                store(data, recordPrefix + requestId, operation);
                out.insert("operation", publicOperation(operation));
            } else entry->setPassword(secret);
            secret.fill(QChar(0));
        } else if (action == "remove") {
            if (!meta->recycleBinEnabled()) return reject("recycle_disabled");
            m_database->recycleEntry(entry);
        } else if (action == "restore" || action == "move") {
            if (action == "restore" && !target)
                target = groups.value(entry->previousParentGroupUuid().toString(QUuid::Id128));
            if (!target || inside(target, bin)) return reject("invalid_group");
            entry->setGroup(target);
        } else if (action == "restore-password") {
            const auto previous = entry->attributes()->value("KDA.Previous");
            if (previous.isEmpty() || !entry->attributes()->isProtected("KDA.Previous")
                || entry->password().isEmpty() || entry->hasReferences()) return reject("invalid_history");
            entry->beginUpdate();
            entry->attributes()->set("KDA.Previous", entry->password(), true);
            entry->setPassword(previous);
            entry->endUpdate();
        } else if (action == "revert") {
            const auto index = args.value("index").toInt(-1);
            if (index < 0 || index >= entry->historyItems().size()) return reject("invalid_history");
            const auto* previous = entry->historyItems().at(index);
            if (pending(previous) || previous->url() != entry->url()) return reject("invalid_history");
            QScopedPointer<Entry> snapshot(previous->clone(Entry::CloneFlags()));
            keepVersion(entry);
            entry->copyDataFrom(snapshot.data());
            auto info = entry->timeInfo();
            info.setLastModificationTime(QDateTime::currentDateTimeUtc());
            entry->setTimeInfo(info);
        } else if (action == "edit") {
            if ((args.contains("title") && entry->attributes()->isProtected(EntryAttributes::TitleKey))
                || (args.contains("username") && entry->attributes()->isProtected(EntryAttributes::UserNameKey)))
                return reject("protected_field");
            entry->beginUpdate();
            if (args.contains("title")) entry->setTitle(title);
            if (args.contains("username")) entry->setUsername(username);
        } else return reject();
        if (args.contains("tags")) entry->setTags(args.value("tags").toString());
        if (args.contains("expires")) {
            entry->setExpires(!expires.isEmpty());
            if (!expires.isEmpty()) entry->setExpiryTime(when.toUTC());
        }
        if (action == "edit") entry->endUpdate();
        out.insert("id", entry->uuidToHex());
    }
    out.remove("version");
    store(data, receipt, {{"digest", digest(args)}, {"result", out}});
    if (!saveWithGuards(&error)) {
        // Discard the mutated graph. A failed commit may have reached disk.
        m_database.reset();
        m_fileDigest.clear();
        return reject(error);
    }
    out.insert("version", QString::fromLatin1(m_fileDigest.toHex()));
    return out;
}

// Called only by the native browser bridge. This method is never dispatched
// by the public management endpoint or the child JSON command loop.
QJsonObject ChildSession::browserOperation(const QString& operationId, const QString& entryId,
                                           const QString& mode, BrowserPhase phase)
{
    QString error;
    if (!m_database || !validId(operationId) || !refresh(&error)) return reject("vault_unavailable");
    auto* data = m_database->metadata()->customData();
    const auto key = recordPrefix + operationId;
    auto op = record(data, key);
    const bool finished = phase == BrowserPhase::Finish;
    if (op.value("mode") != mode || op.value("id") != entryId
        || op.value("state") != (finished ? "submitting" : "prepared")) return reject("operation_state_conflict");
    auto* e = findUniqueEntry(Tools::hexToUuid(entryId), &error);
    if (!e || e->isExpired() || e->customData()->value(activeKey) != operationId || op.value("binding") != binding(e)
        || !e->attributes()->isProtected(candidateKey) || e->attributes()->isProtected(EntryAttributes::URLKey)
        || originOf(e->url()).isEmpty()) return reject("operation_conflict");
    if (phase == BrowserPhase::Inspect) {
        return {{"ok", true}, {"origin", originOf(e->url())}, {"domain", QUrl(e->url()).host()},
                {"has_otp", e->hasTotp()}};
    }
    op.insert("state", finished ? "pending" : "submitting");
    store(data, key, op);
    if (!saveWithGuards(&error)) {
        m_database.reset();
        m_fileDigest.clear();
        return reject(error);
    }
    if (finished) return {{"ok",true}};
    return {{"ok", true}, {"username", e->username()}, {"origin", originOf(e->url())},
            {"domain", QUrl(e->url()).host()}, {"has_otp", e->hasTotp()},
            {"password", e->attributes()->value(candidateKey)}, {"current", e->password()}};
}

// Only main()'s terminal path calls this. The caller has opened the vault
// with a freshly entered master password and collected the value on /dev/tty.
QJsonObject ChildSession::ownerAction(const QString& action, const QString& id,
                                      const QString& value, const QString& field)
{
    if (!m_database || !m_database->rootGroup()) return reject();
    auto* root = m_database->rootGroup();
    auto* bin = m_database->metadata()->recycleBin();
    Entry* entry = nullptr;
    Group* folder = nullptr;
    for (auto* g : root->groupsRecursive(true)) {
        if (g->uuidToHex() == id) {
            if (folder) return reject("ambiguous_group");
            folder = g;
        }
        for (auto* e : g->entries()) if (e->uuidToHex() == id) {
            if (entry) return reject("ambiguous_entry");
            entry = e;
        }
    }
    if (action == "empty-trash" || action == "purge-group") {
        auto* scope = action == "empty-trash" ? bin : folder;
        if (!scope || scope == root || !inside(scope, bin) || (action == "purge-group" && scope == bin))
            return reject("invalid_group");
        for (auto* e : scope->entriesRecursive()) if (pending(e)) return reject("operation_pending");
        if (action == "empty-trash") m_database->emptyRecycleBin();
        else delete scope;
    } else {
        if (!entry || pending(entry)) return reject("entry_unavailable");
        if (action == "purge") {
            if (!inside(entry->group(), bin)) return reject("not_recycled");
            delete entry;
        } else if (inside(entry->group(), bin)) return reject("invalid_entry_state");
        else if (action == "delete-history") {
            bool valid = false;
            const int index = field.toInt(&valid);
            const auto history = entry->historyItems();
            if (!valid || index < 0 || index >= history.size()) return reject("invalid_history");
            entry->removeHistoryItems({history.at(index)});
        } else if (action == "clear-history") {
            const auto history = entry->historyItems();
            entry->removeHistoryItems(history);
            entry->attributes()->remove("KDA.Previous");
            for (const auto& key : entry->attributes()->keys())
                if (key.startsWith("KDA.Rejected.")) entry->attributes()->remove(key);
        } else if (action == "totp") {
            if (!value.startsWith("otpauth://totp/")) return reject("invalid_totp");
            auto settings = Totp::parseSettings(value);
            if (!settings || !Totp::checkValidSettings(settings).isEmpty()) return reject("invalid_totp");
            entry->setTotp(settings);
        } else if (action == "remove-totp") {
            entry->setTotp({});
        } else if (action == "password") {
            if (value.isEmpty()) return reject();
            entry->beginUpdate();
            if (!entry->password().isEmpty())
                entry->attributes()->set("KDA.Previous", entry->password(), true);
            entry->setPassword(value);
            entry->endUpdate();
        } else if (action == "add-url") {
            if (originOf(value).isEmpty() || value.contains('{')) return reject("invalid_url");
            int index = 1;
            const auto prefix = EntryAttributes::AdditionalUrlAttribute + "_";
            while (entry->attributes()->hasKey(prefix + QString::number(index))) ++index;
            entry->beginUpdate();
            entry->attributes()->set(prefix + QString::number(index), value, true);
            entry->endUpdate();
        } else if (action == "field") {
            static const QRegularExpression name("\\A[A-Za-z0-9 _-]{1,64}\\z");
            if (!name.match(field).hasMatch() || value.isEmpty()) return reject();
            entry->beginUpdate();
            entry->attributes()->set("KDA.Field." + field, value, true);
            entry->endUpdate();
        } else return reject();
    }
    QString error;
    if (!saveWithGuards(&error)) return reject(error);
    return {{"ok",true}, {"status","saved"}};
}
