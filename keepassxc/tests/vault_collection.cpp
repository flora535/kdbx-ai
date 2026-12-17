#include "VaultCollection.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"
#include <QCoreApplication>
#include <QFile>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QSet>
#include <cstdio>

#define CHECK(condition) do { if (!(condition)) { std::fprintf(stderr, "check failed at line %d\n", __LINE__); return 1; } } while (false)

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    CHECK(dir.isValid());
    const QString a = dir.path() + "/a.kdbx", b = dir.path() + "/b.kdbx";
    auto db = QSharedPointer<Database>::create();
    auto key = QSharedPointer<CompositeKey>::create();
    auto password = QSharedPointer<PasswordKey>::create();
    password->setPassword("synthetic-master"); key->addKey(password); db->setKey(key);
    QString firstId;
    for (int i = 0; i < 25; ++i) {
        auto* entry = new Entry(); entry->setUuid(QUuid::createUuid()); entry->setGroup(db->rootGroup());
        entry->setTitle(QString("Synthetic %1").arg(i));
        entry->setUsername("personal"); entry->setPassword("synthetic-personal");
        if (!i) firstId = entry->uuidToHex();
    }
    QString error;
    CHECK(db->saveAs(a, Database::Atomic, {}, &error));
    CHECK(QFile::copy(a, b));
    auto work = QSharedPointer<Database>::create();
    CHECK(work->open(b, key, &error));
    auto* entry = work->rootGroup()->entries().first();
    CHECK(entry->uuidToHex() == firstId);
    entry->setUsername("work"); entry->setPassword("synthetic-work");
    CHECK(work->saveAs(b, Database::Atomic, {}, &error));
    const QString aid(32, 'a'), bid(32, 'b'), missing(32, 'c');
    auto record = [](const QString& id, const QString& name, const QString& path) {
        return QJsonObject{{"id", id}, {"name", name}, {"path", path}};
    };
    const auto factory = [](const QString&, const QString&) {
        return ChildSession::CredentialSource([](QString* value, QString*) { *value = "synthetic-master"; return true; });
    };
    VaultCollection vaults({record(aid, "Personal", a), record(bid, "Work", b),
        record(missing, "Unavailable", dir.path() + "/missing.kdbx")}, factory);
    CHECK(vaults.valid());
    CHECK(vaults.status()["vaults"].toArray().size() == 3);
    QSet<QString> identities;
    int offset = 0;
    QString snapshot;
    do {
        const auto page = vaults.entries("Synthetic", offset, {}, snapshot);
        CHECK(page["ok"].toBool() && page["partial"].toBool());
        snapshot = page["snapshot"].toString();
        CHECK(page["unavailable_vaults"].toArray().size() == 1);
        for (const auto& value : page["entries"].toArray()) {
            const auto row = value.toObject();
            CHECK(!row.contains("username") && !row.contains("password"));
            const auto identity = row["vault_id"].toString() + ":" + row["id"].toString();
            CHECK(!identities.contains(identity)); identities.insert(identity);
        }
        if (page["next_offset"].isNull()) break;
        CHECK(page["next_offset"].toInt() > offset);
        offset = page["next_offset"].toInt();
    } while (offset < 100);
    CHECK(identities.size() == 50);
    CHECK(vaults.entries("Other query", 20, {}, snapshot)["error"] == "search_changed_retry_from_start");
    bool exit = false;
    const QJsonObject request{{"op", "login"}, {"id", firstId}};
    CHECK(vaults.session(aid)->handle(request, &exit)["username"].toString() == "personal");
    CHECK(vaults.session(bid)->handle(request, &exit)["username"].toString() == "work");
    CHECK(!vaults.session(missing) && !vaults.session(QString(32, 'f')));
    CHECK(vaults.entries("", 0, QString(32, 'f'))["error"].toString() == "unknown_vault");
    CHECK(vaults.entries("", 0, missing)["ok"].toBool() == false);
    CHECK(vaults.entries("", 0, bid)["entries"].toArray().first().toObject()["vault_name"] == "Work");
    int reads = 0;
    VaultCollection lifetime({record(aid, "Personal", a)}, [&](const QString&, const QString&) {
        return ChildSession::CredentialSource([&](QString* value, QString* error) {
            if (++reads == 1) { *error = "unavailable"; return false; }
            *value = "synthetic-master";
            return true;
        });
    });
    CHECK(!lifetime.session(aid) && !lifetime.session(aid) && reads == 1);
    lifetime.beginRequest();
    CHECK(lifetime.session(aid) && reads == 2);
    const auto now = VaultCollection::Clock::now();
    lifetime.expireIdle(now + std::chrono::minutes(4));
    CHECK(lifetime.status()["status"] == "ready" && reads == 2);
    lifetime.expireIdle(now + std::chrono::minutes(5));
    CHECK(lifetime.session(aid) && reads == 3);
    lifetime.releaseAll();
    CHECK(reads == 3 && lifetime.session(aid) && reads == 4);
    VaultCollection duplicate({record(aid, "One", a), record(bid, "Alias", a)}, factory);
    CHECK(!duplicate.valid());
    std::puts("Multi-vault isolation, copied UUIDs, pagination and partial failures verified.");
}
