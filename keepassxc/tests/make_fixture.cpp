/*
 * Test-only fixture generator for the kdbx-ai native unlock prototype.
 * This is not part of the child executable.
 */

#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QFileInfo>
#include <QString>

#include <cstdio>

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    if (argc != 3) {
        std::fprintf(stderr, "usage: kdbx-ai-make-fixture <path> <password>\n");
        return 2;
    }

    const QString path = QString::fromLocal8Bit(argv[1]);
    const QString password = QString::fromLocal8Bit(argv[2]);

    auto db = QSharedPointer<Database>::create();
    auto key = QSharedPointer<CompositeKey>::create();
    auto passwordKey = QSharedPointer<PasswordKey>::create();
    passwordKey->setPassword(password);
    key->addKey(passwordKey);
    db->setKey(key);

    Group* root = db->rootGroup();
    if (!root) {
        return 3;
    }
    root->setName(QStringLiteral("Synthetic root"));

    auto* group = new Group();
    group->setName(QStringLiteral("Synthetic group"));
    group->setParent(root);

    auto* entry = new Entry();
    entry->setGroup(group);
    entry->setTitle(QStringLiteral("Synthetic entry"));
    entry->setUsername(QStringLiteral("synthetic-user"));
    entry->setPassword(QStringLiteral("synthetic-entry-password"));
    entry->setUrl(QStringLiteral("https://example.invalid/"));

    QString error;
    if (!db->saveAs(path, Database::Atomic, QString(), &error)) {
        std::fprintf(stderr, "fixture save failed: %s\n", error.toLocal8Bit().constData());
        return 1;
    }

    std::printf("fixture=%s\n", QFileInfo(path).absoluteFilePath().toLocal8Bit().constData());
    return 0;
}
