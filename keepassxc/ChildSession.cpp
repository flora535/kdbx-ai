/*
 * kdbx-ai child session implementation.
 *
 * This file is part of the kdbx-ai patch to KeePassXC 2.7.12.
 */

#include "ChildSession.h"

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
#include "MasterPasswordDialog.h"
#include "SecureEventInput.h"
#include <QMessageBox>
#endif
#include "UnlockFd.h"
#include "core/Clock.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/PasswordGenerator.h"
#include "core/Tools.h"
#include "core/Totp.h"
#include "crypto/CryptoHash.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"


#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
#include "TestUnlockHook.h"
#endif

#include <botan/mem_ops.h>

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include "VaultLock.h"
#include <QRegularExpression>
#include <QSet>
#include <QTemporaryFile>
#include <QTimer>
#include <QUrl>

#include <algorithm>

namespace
{
    constexpr int MAX_TITLE_BYTES = 1024;
    constexpr int MAX_USERNAME_BYTES = 2048;
    constexpr int MAX_URL_BYTES = 8192;

    bool inRecycleBin(const Group* group, const Group* recycle)
    {
        for (; group; group = group->parentGroup()) {
            if (group == recycle) {
                return true;
            }
        }
        return false;
    }

    QString visibleTitle(const Entry* entry)
    {
        return entry->attributes()->isProtected(EntryAttributes::TitleKey) ? QString() : entry->title();
    }

    QString entryHostname(const Entry* entry)
    {
        if (entry->attributes()->isProtected(EntryAttributes::URLKey)) {
            return {};
        }
        const QUrl url(entry->url(), QUrl::StrictMode);
        if (!url.isValid() || (url.scheme() != QLatin1String("https") && url.scheme() != QLatin1String("http"))) {
            return {};
        }
        return url.host();
    }

    QStringList groupPath(const Group* group)
    {
        QStringList path;
        for (; group; group = group->parentGroup()) {
            path.prepend(group->name());
        }
        return path;
    }

    QJsonObject okObject()
    {
        return QJsonObject{{QStringLiteral("ok"), true}};
    }

    QJsonObject errorObject(const QString& error)
    {
        return QJsonObject{{QStringLiteral("ok"), false}, {QStringLiteral("error"), error}};
    }

    bool readStringField(const QJsonObject& request,
                         const QString& name,
                         int maxBytes,
                         bool allowEmpty,
                         QString* value,
                         QString* error)
    {
        const auto jsonValue = request.value(name);
        if (!jsonValue.isString()) {
            *error = QStringLiteral("invalid request");
            return false;
        }

        const QString text = jsonValue.toString();
        if (text.contains(QChar(0))) {
            *error = QStringLiteral("invalid request");
            return false;
        }
        if (!allowEmpty && text.isEmpty()) {
            *error = QStringLiteral("invalid request");
            return false;
        }
        if (text.toUtf8().size() > maxBytes) {
            *error = QStringLiteral("request field too large");
            return false;
        }

        *value = text;
        return true;
    }

    bool parseEntryId(const QJsonObject& request, QUuid* uuid, QString* error)
    {
        const auto jsonValue = request.value(QStringLiteral("id"));
        if (!jsonValue.isString()) {
            *error = QStringLiteral("invalid request");
            return false;
        }

        const QString id = jsonValue.toString();
        static const QRegularExpression idRegex(QStringLiteral("^[0-9a-f]{32}$"));
        if (!idRegex.match(id).hasMatch() || !Tools::isValidUuid(id)) {
            *error = QStringLiteral("invalid entry id");
            return false;
        }

        *uuid = Tools::hexToUuid(id);
        if (uuid->isNull()) {
            *error = QStringLiteral("invalid entry id");
            return false;
        }
        return true;
    }

    void collectEntries(Group* group, const QUuid& uuid, QList<Entry*>* matches)
    {
        if (!group) {
            return;
        }
        for (Entry* entry : group->entries()) {
            if (entry->uuid() == uuid) {
                matches->append(entry);
            }
        }
        for (Group* child : group->children()) {
            collectEntries(child, uuid, matches);
        }
    }

    void wipeQString(QString* value)
    {
        if (value) {
            value->fill(QChar(0));
        }
    }

    /*
     * Derive the PasswordKey value exactly as PasswordKey::setPassword() does,
     * but scrub the UTF-8 master and the digest copies ourselves.  The raw
     * master is wiped before the KDF/database open begins; only the SHA-256
     * password key survives in the CompositeKey (which the writer needs).
     */
    bool derivePasswordKey(QString* master, PasswordKey* passwordKey)
    {
        if (!master || !passwordKey) {
            return false;
        }

        QByteArray utf8 = master->toUtf8();
        wipeQString(master);

        QByteArray digest = CryptoHash::hash(utf8, CryptoHash::Sha256);
        Botan::secure_scrub_memory(utf8.data(), static_cast<size_t>(utf8.size()));
        utf8.clear();

        if (digest.size() != 32) {
            Botan::secure_scrub_memory(digest.data(), static_cast<size_t>(digest.size()));
            digest.clear();
            return false;
        }

        passwordKey->setRawKey(digest);
        Botan::secure_scrub_memory(digest.data(), static_cast<size_t>(digest.size()));
        digest.clear();
        return true;
    }
} // namespace

ChildSession::ChildSession(const QString& vaultPath, CredentialSource credentialSource)
    : m_vaultPath(vaultPath)
    , m_credentialSource(std::move(credentialSource))
{
}

QJsonObject ChildSession::handle(const QJsonObject& request, bool* shouldExit)
{
    *shouldExit = false;

    const auto opValue = request.value(QStringLiteral("op"));
    if (!opValue.isString()) {
        return errorObject(QStringLiteral("invalid request"));
    }

    const QString op = opValue.toString();
    if (m_database && (op == QStringLiteral("entries") || op == QStringLiteral("login")
                       || op == QStringLiteral("connector_config") || op == QStringLiteral("totp"))) {
        QString error;
        if (!refresh(&error)) return errorObject(error);
    }
    if (op == "manage" && request.size() == 2 && request.value("args").isObject())
        return manage(request.value("args").toObject());
    if (op == QStringLiteral("unlock")) {
        return unlock(request);
    }
    if (op == QStringLiteral("entries")) {
        return entries(request);
    }
    if (op == QStringLiteral("login")) {
        return login(request);
    }
    if (op == QStringLiteral("totp")) {
        return totp(request);
    }
    if (op == QStringLiteral("connector_config")) {
        return connectorConfig(request);
    }
#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    if (op == QStringLiteral("create")) {
        return create(request);
    }
    if (op == QStringLiteral("write_url")) {
        return writeUrl(request);
    }
#endif
    if (op == QStringLiteral("close")) {
        m_database.reset();
        m_fileDigest.clear();
        *shouldExit = true;
        return okObject();
    }

    return errorObject(QStringLiteral("unknown operation"));
}

QJsonObject ChildSession::unlock(const QJsonObject& request)
{
    if (m_database) {
        return errorObject(QStringLiteral("already unlocked"));
    }
    if (m_credentialAttempted) {
        // One credential prompt/attempt per surviving child task.  A cancelled
        // or failed prompt is final for this process; the parent must start a
        // new task to ask again.
        return errorObject(QStringLiteral("unlock unavailable"));
    }

    // The production protocol never carries a plaintext master password over
    // IPC.  Test-only fields are handled below and are compiled out of release
    // builds entirely.
    if (request.contains(QStringLiteral("password"))) {
        return errorObject(QStringLiteral("invalid request"));
    }

#ifndef KDBX_AI_ENABLE_TEST_UNLOCK
    if (request.size() != 1) {
        return errorObject(QStringLiteral("invalid request"));
    }
#endif

    const QFileInfo vaultInfo(m_vaultPath);
    if (!vaultInfo.exists() || !vaultInfo.isFile() || !vaultInfo.isReadable()) {
        return errorObject(QStringLiteral("database file unreadable"));
    }

    // Record the complete file digest before reading and verify it again after
    // the database has been parsed.  This closes the unlock-time race between
    // another writer (for example Strongbox) and our in-memory copy.
    QByteArray digestBefore;
    if (!fileDigest(&digestBefore)) {
        return errorObject(QStringLiteral("database file unreadable"));
    }

    m_credentialAttempted = true;

    QString password;
    bool havePassword = false;

#ifndef KDBX_AI_ENABLE_TEST_UNLOCK
    QString credentialError;
    const bool read = m_credentialSource ? m_credentialSource(&password, &credentialError)
                                         : UnlockFd::readPassword(&password, &credentialError);
    if (!read) {
        wipeQString(&password);
        return errorObject(credentialError);
    }
    havePassword = true;
#endif

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    QString testPassword;
    if (m_credentialSource) {
        QString reason;
        if (!m_credentialSource(&password, &reason)) return errorObject(reason);
        havePassword = true;
    }
    const auto testMode = TestUnlockHook::modeFor(request, &testPassword);
    if (testMode == TestUnlockHook::Mode::Invalid) {
        wipeQString(&testPassword);
        return errorObject(QStringLiteral("invalid request"));
    }
    if (testMode == TestUnlockHook::Mode::Cancel) {
        wipeQString(&testPassword);
        return errorObject(QStringLiteral("unlock cancelled"));
    }
    if (testMode == TestUnlockHook::Mode::DirectPassword) {
        password = testPassword;
        havePassword = true;
        wipeQString(&testPassword);
    } else if (testMode == TestUnlockHook::Mode::NativeAccept
               || testMode == TestUnlockHook::Mode::NativeCancel) {
        TestUnlockHook::configureDialog(testMode, testPassword);
        wipeQString(&testPassword);
    }
#endif

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    if (!havePassword) {
        SecureEventInputGuard secureInput;
        QString promptError;
        if (!promptForMasterPassword(secureInput, &password, &promptError)) {
            wipeQString(&password);
            return errorObject(promptError);
        }
    }
#endif

    if (password.isEmpty()) {
        wipeQString(&password);
        return errorObject(QStringLiteral("empty master password"));
    }

    auto key = QSharedPointer<CompositeKey>::create();
    auto passwordKey = QSharedPointer<PasswordKey>::create();
    if (!derivePasswordKey(&password, passwordKey.data())) {
        wipeQString(&password);
        return errorObject(QStringLiteral("key derivation failed"));
    }
    key->addKey(passwordKey);

    auto database = QSharedPointer<Database>::create();
    QString openError;
    const bool opened = database->open(m_vaultPath, key, &openError);
    // derivePasswordKey() already wiped the raw master; keep the explicit wipe
    // so future refactors cannot accidentally retain it across the open call.
    wipeQString(&password);

    if (!opened) {
        database->releaseData();
        // The pinned reader exposes text only. Match its fixed authentication
        // messages here and keep the full upstream error inside this process.
        const auto kdbx4Mismatch = QCoreApplication::translate("Kdbx4Reader", "(HMAC mismatch)");
        const auto kdbx3Mismatch = QCoreApplication::translate(
            "Kdbx3Reader",
            "Invalid credentials were provided, please try again.\n"
            "If this reoccurs, then your database file may be corrupt.");
        if (openError.endsWith(kdbx4Mismatch) || openError.endsWith(kdbx3Mismatch)) {
            return errorObject(QStringLiteral("database authentication failed"));
        }
        return errorObject(QStringLiteral("database open failed"));
    }
    if (!database->rootGroup()) {
        database->releaseData();
        return errorObject(QStringLiteral("invalid database"));
    }

    QByteArray digestAfter;
    if (!fileDigest(&digestAfter) || digestAfter != digestBefore) {
        database->releaseData();
        return errorObject(QStringLiteral("database changed during unlock"));
    }

    m_database = database;
    m_fileDigest = digestAfter;
    return okObject();
}

bool ChildSession::refresh(QString* error)
{
    QByteArray before;
    if (!fileDigest(&before)) {
        *error = QStringLiteral("database file unreadable");
        return false;
    }
    if (before == m_fileDigest) return true;
    auto updated = QSharedPointer<Database>::create();
    QString openError;
    QByteArray after;
    // Reuse the derived key only within the lifetime of this open session.
    if (!updated->open(m_vaultPath, m_database->key(), &openError) || !fileDigest(&after) || before != after) {
        *error = QStringLiteral("database file changed on disk");
        return false;
    }
    m_database = updated;
    m_fileDigest = after;
    return true;
}

QJsonObject ChildSession::entries(const QJsonObject& request)
{
    if (!m_database || !m_database->rootGroup()) {
        return errorObject(QStringLiteral("not unlocked"));
    }
    QString query;
    QString error;
    const int offset = request.value(QStringLiteral("offset")).toInt(-1);
    if (offset < 0 || !readStringField(request, QStringLiteral("query"), 1024, true, &query, &error)) {
        return errorObject(QStringLiteral("invalid request"));
    }
    static const QRegularExpression space(QStringLiteral("\\s+"));
    const auto terms = query.split(space, Qt::SkipEmptyParts);
    constexpr int PAGE_SIZE = 20;
    // Keep the response bounded after the broker re-encodes Unicode as ASCII JSON escapes.
    constexpr int PAGE_BYTES = 30 * 1024;
    int bytes = 0;
    int matches = 0;
    QJsonValue nextOffset(QJsonValue::Null);
    QJsonArray rows;
    for (const auto* group : m_database->rootGroup()->groupsRecursive(true)) {
        if (inRecycleBin(group, m_database->metadata()->recycleBin()) || !group->resolveSearchingEnabled()) {
            continue;
        }
        const auto path = groupPath(group);
        for (const auto* entry : group->entries()) {
            if (hasUnsettledOperation(entry)) continue;
            const auto title = visibleTitle(entry);
            const auto domain = entryHostname(entry);
            const auto searchable = title + QLatin1Char(' ') + domain + QLatin1Char(' ') + path.join(QLatin1Char(' '));
            if (!std::all_of(terms.cbegin(), terms.cend(), [&](const QString& term) {
                    return searchable.contains(term, Qt::CaseInsensitive);
                })) {
                continue;
            }
            if (matches++ < offset) {
                continue;
            }
            const QJsonObject row{
                {QStringLiteral("id"), entry->uuidToHex()},
                {QStringLiteral("title"), title},
                {QStringLiteral("groups"), QJsonArray::fromStringList(path)},
                {QStringLiteral("domain"), domain.isEmpty() ? QJsonValue() : QJsonValue(domain)},
            };
            const int rowBytes = QJsonDocument(row).toJson(QJsonDocument::Compact).size() + 1;
            if (rows.size() == PAGE_SIZE || bytes + rowBytes > PAGE_BYTES) {
                if (rows.isEmpty()) {
                    return errorObject(QStringLiteral("entry metadata too large"));
                }
                nextOffset = matches - 1;
                break;
            }
            rows.append(row);
            bytes += rowBytes;
        }
        if (!nextOffset.isNull()) {
            break;
        }
    }
    auto response = okObject();
    response.insert(QStringLiteral("entries"), rows);
    response.insert(QStringLiteral("next_offset"), nextOffset);
    return response;
}

QJsonObject ChildSession::login(const QJsonObject& request)
{
    if (!m_database) {
        return errorObject(QStringLiteral("not unlocked"));
    }

    QString error;
    QUuid uuid;
    if (!parseEntryId(request, &uuid, &error)) {
        return errorObject(error);
    }

    Entry* entry = findUniqueEntry(uuid, &error);
    if (!entry) {
        return errorObject(error);
    }

    // A credential reference may only select the same field of a live entry
    // in this vault. Never expand arbitrary placeholders or custom attributes.
    auto resolve = [&](bool password, QString* result) {
        static const QRegularExpression reference(
            "\\A\\{REF:([PU])@I:([0-9A-F]{32})\\}\\z", QRegularExpression::CaseInsensitiveOption);
        QSet<QUuid> visited;
        auto* source = entry;
        while (source && visited.size() < 10 && !visited.contains(source->uuid())) {
            if (hasUnsettledOperation(source) || source->isExpired()
                || !source->group()->resolveSearchingEnabled()) return false;
            visited.insert(source->uuid());
            const auto value = password ? source->password() : source->username();
            const auto match = reference.match(value);
            if (!match.hasMatch()) {
                if (value.contains("{REF:", Qt::CaseInsensitive) || value.contains("{S:", Qt::CaseInsensitive))
                    return false;
                *result = value;
                return true;
            }
            if (match.captured(1).toUpper() != (password ? "P" : "U")) return false;
            source = findUniqueEntry(Tools::hexToUuid(match.captured(2)), &error);
        }
        return false;
    };
    QString username, password;
    if (!resolve(false, &username) || !resolve(true, &password)) return errorObject("entry_unavailable");
    QJsonObject response = okObject();
    response.insert(QStringLiteral("username"), username);
    response.insert(QStringLiteral("password"), password);
    response.insert(QStringLiteral("has_otp"), entry->hasTotp());
    response.insert(QStringLiteral("domain"), entryHostname(entry).toLower());
#ifdef Q_OS_MACOS
    if (!entryHostname(entry).isEmpty()) {
        const QUrl url(entry->url(), QUrl::StrictMode);
        response.insert("origin", url.adjusted(QUrl::RemovePath | QUrl::RemoveQuery | QUrl::RemoveFragment
            | QUrl::RemoveUserInfo).toString(QUrl::FullyEncoded));
    }
#endif
    return response;
}

QJsonObject ChildSession::connectorConfig(const QJsonObject& request)
{
    QString error;
    QUuid uuid;
    if (!m_database) return errorObject(QStringLiteral("not unlocked"));
    if (!parseEntryId(request, &uuid, &error)) return errorObject(error);
    Entry* entry = findUniqueEntry(uuid, &error);
    if (!entry) return errorObject(error);
    if (entry->isExpired() || hasUnsettledOperation(entry) || !entry->url().isEmpty()) return errorObject(QStringLiteral("invalid connector credential"));
    // Connector JSON is literal; KDBX placeholder expansion would corrupt tokens or policy.
    QByteArray payload = entry->password().toUtf8();
    if (payload.size() > 48 * 1024) {
        Botan::secure_scrub_memory(payload.data(), size_t(payload.size()));
        return errorObject(QStringLiteral("invalid connector credential"));
    }
    const auto document = QJsonDocument::fromJson(payload);
    Botan::secure_scrub_memory(payload.data(), size_t(payload.size()));
    if (!document.isObject()) return errorObject(QStringLiteral("invalid connector credential"));
    return {{QStringLiteral("ok"), true}, {QStringLiteral("configuration"), document.object()}};
}

QJsonObject ChildSession::totp(const QJsonObject& request)
{
    if (!m_database) {
        return errorObject(QStringLiteral("not unlocked"));
    }

    QString error;
    QUuid uuid;
    if (!parseEntryId(request, &uuid, &error)) {
        return errorObject(error);
    }

    Entry* entry = findUniqueEntry(uuid, &error);
    if (!entry) {
        return errorObject(error);
    }

    if (entry->isExpired() || !entry->group()->resolveSearchingEnabled()) return errorObject("otp unavailable");
    const auto settings = entry->totpSettings();
    if (!settings) {
        return errorObject(QStringLiteral("otp unavailable"));
    }

    // Use one timestamp for both code generation and valid_for so the value
    // remains consistent across a step boundary.
    const quint64 now = Clock::currentDateTimeUtc().toSecsSinceEpoch();
    bool valid = false;
    const QString code = Totp::generateTotp(settings, &valid, now);
    if (!valid || code.isEmpty()) {
        return errorObject(QStringLiteral("otp unavailable"));
    }

    const quint32 step = settings->step == 0 ? Totp::DEFAULT_STEP : settings->step;
    quint64 validFor = step - (now % step);
    validFor = qBound<quint64>(1, validFor, step);

    QJsonObject response = okObject();
    response.insert(QStringLiteral("otp"), code);
    response.insert(QStringLiteral("valid_for"), static_cast<int>(qMin<quint64>(validFor, 0x7fffffffULL)));
    return response;
}

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
QJsonObject ChildSession::create(const QJsonObject& request)
{
    if (!m_database) {
        return errorObject(QStringLiteral("not unlocked"));
    }

    QString title;
    QString username;
    QString url;
    QString error;
    if (!readStringField(request, QStringLiteral("title"), MAX_TITLE_BYTES, false, &title, &error)
        || !readStringField(request, QStringLiteral("username"), MAX_USERNAME_BYTES, true, &username, &error)
        || !readStringField(request, QStringLiteral("url"), MAX_URL_BYTES, true, &url, &error)) {
        return errorObject(error);
    }

    Group* root = m_database->rootGroup();
    if (!root) {
        return errorObject(QStringLiteral("invalid database"));
    }

    // The protocol generates passwords internally with KeePassXC's default
    // strong policy; callers cannot supply length, classes or flags.
    PasswordGenerator generator;
    QString generatedPassword = generator.generatePassword();
    if (generatedPassword.size() < 20) {
        generatedPassword.fill(QChar(0));
        return errorObject(QStringLiteral("password generation failed"));
    }

    Entry* entry = new Entry();
    QUuid uuid = QUuid::createUuid();
    for (int attempt = 0; attempt < 8 && (uuid.isNull() || entryUuidExists(uuid)); ++attempt) {
        uuid = QUuid::createUuid();
    }
    if (uuid.isNull() || entryUuidExists(uuid)) {
        delete entry;
        generatedPassword.fill(QChar(0));
        return errorObject(QStringLiteral("could not allocate entry id"));
    }

    entry->setUuid(uuid);
    entry->setTitle(title);
    entry->setUsername(username);
    entry->setUrl(url);
    entry->setPassword(generatedPassword);
    generatedPassword.fill(QChar(0));

    const TimeInfo rootTimeBefore = root->timeInfo();
    entry->setGroup(root);

    if (!saveWithGuards(&error)) {
        rollbackCreatedEntry(entry);
        root->setTimeInfo(rootTimeBefore);
        return errorObject(error);
    }

    QJsonObject response = okObject();
    response.insert(QStringLiteral("id"), entry->uuidToHex());
    return response;
}
#endif

Entry* ChildSession::findUniqueEntry(const QUuid& uuid, QString* error) const
{
    QList<Entry*> matches;
    collectEntries(m_database ? m_database->rootGroup() : nullptr, uuid, &matches);

    if (matches.isEmpty()) {
        *error = QStringLiteral("entry not found");
        return nullptr;
    }
    if (matches.size() > 1) {
        *error = QStringLiteral("ambiguous entry id");
        return nullptr;
    }

    auto* entry = matches.first();
    if (inRecycleBin(entry->group(), m_database->metadata()->recycleBin())) {
        *error = QStringLiteral("entry not found");
        return nullptr;
    }
    return entry;
}

#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
QJsonObject ChildSession::writeUrl(const QJsonObject& request)
{
    if (!m_database) {
        return errorObject(QStringLiteral("not unlocked"));
    }

    QString error;
    QString value;
    QUuid uuid;
    if (!parseEntryId(request, &uuid, &error)
        || !readStringField(request, QStringLiteral("url"), MAX_URL_BYTES, false, &value, &error)) {
        return errorObject(error);
    }
    const QUrl url(value, QUrl::StrictMode);
    if (!url.isValid() || url.host().isEmpty() || !url.userInfo().isEmpty()
        || url.hasQuery() || url.hasFragment() || url.path() != QLatin1String("/")
        || (url.scheme() != QLatin1String("https") && url.scheme() != QLatin1String("http"))) {
        return errorObject(QStringLiteral("invalid request"));
    }
    Entry* entry = findUniqueEntry(uuid, &error);
    if (!entry) {
        return errorObject(error);
    }

    QMessageBox confirmation(QMessageBox::Question,
                             QStringLiteral("Save URL to KDBX"),
                             QString(),
                             QMessageBox::Yes | QMessageBox::No);
    confirmation.setTextFormat(Qt::PlainText);
    confirmation.setText(QStringLiteral("Replace the URL of this entry?\n\n%1\n%2\n\nNew URL: %3")
                             .arg(groupPath(entry->group()).join(QStringLiteral(" / ")), visibleTitle(entry), value));
    confirmation.setDefaultButton(QMessageBox::No);
    confirmation.setEscapeButton(QMessageBox::No);
    QTimer::singleShot(90000, &confirmation, &QMessageBox::reject);
#ifdef KDBX_AI_ENABLE_TEST_UNLOCK
    const auto synthetic = request.value(QStringLiteral("test_url_confirmation"));
    if (synthetic.isBool()) {
        const int button = synthetic.toBool() ? QMessageBox::Yes : QMessageBox::No;
        QTimer::singleShot(0, &confirmation, [&confirmation, button]() { confirmation.done(button); });
    }
#endif
    if (confirmation.exec() != QMessageBox::Yes) {
        return errorObject(QStringLiteral("url write declined"));
    }

    const auto previousUrl = entry->url();
    if (previousUrl == value) {
        return okObject();
    }
    const auto previousTime = entry->timeInfo();
    auto* attributes = entry->attributes();
    const auto& key = EntryAttributes::URLKey;
    const bool protectedUrl = attributes->isProtected(key);
    attributes->set(key, value, protectedUrl);
    if (!saveWithGuards(&error)) {
        attributes->set(key, previousUrl, protectedUrl);
        entry->setTimeInfo(previousTime);
        return errorObject(error);
    }
    return okObject();
}
#endif

bool ChildSession::entryUuidExists(const QUuid& uuid) const
{
    QList<Entry*> matches;
    collectEntries(m_database ? m_database->rootGroup() : nullptr, uuid, &matches);
    return !matches.isEmpty();
}

bool ChildSession::saveWithGuards(QString* error)
{
    if (!m_database) {
        *error = QStringLiteral("not unlocked");
        return false;
    }
    if (m_fileDigest.size() != 32) {
        *error = QStringLiteral("database state unverified");
        return false;
    }

    // Serialize kdbx-ai writers.  The lock lives next to the vault so the
    // kernel lock is shared by every child working on this vault.
    VaultLock writeLock(m_vaultPath);
    if (!writeLock.acquired()) {
        *error = QStringLiteral("writer lock unavailable");
        return false;
    }

    QByteArray currentDigest;
    if (!fileDigest(&currentDigest)) {
        *error = QStringLiteral("database file unreadable");
        return false;
    }
    if (currentDigest != m_fileDigest) {
        *error = QStringLiteral("database file changed on disk");
        return false;
    }

    if (!backupEncrypted(error)) return false;
    QTemporaryFile staged(m_vaultPath + ".write-XXXXXX");
    KeePass2Writer writer;
    if (!staged.open() || !writer.writeDatabase(&staged, m_database.data()) || writer.hasError()
        || !staged.flush() || ::fsync(staged.handle()) || !staged.seek(0)) {
        *error = QStringLiteral("save failed");
        return false;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    Database verified;
    QString reason;
    if (!hash.addData(&staged) || !verified.open(staged.fileName(), m_database->key(), &reason)) {
        *error = QStringLiteral("vault_verification_failed");
        return false;
    }
    const QByteArray savedDigest = hash.result();
    if (!fileDigest(&currentDigest) || currentDigest != m_fileDigest) {
        *error = QStringLiteral("database file changed on disk");
        return false;
    }
    if (!::geteuid()) {
        struct stat owner{};
        if (::lstat(QFile::encodeName(m_vaultPath).constData(), &owner) || !S_ISREG(owner.st_mode)
            || ::fchown(staged.handle(), owner.st_uid, owner.st_gid) || ::fsync(staged.handle())) {
            *error = "save failed";
            return false;
        }
    }
    if (::rename(QFile::encodeName(staged.fileName()).constData(), QFile::encodeName(m_vaultPath).constData())) {
        *error = QStringLiteral("save failed");
        return false;
    }
    staged.setAutoRemove(false);
    if (!syncVaultDirectory(m_vaultPath) || !fileDigest(&currentDigest) || currentDigest != savedDigest) {
        *error = QStringLiteral("commit_uncertain");
        return false;
    }
    m_fileDigest = savedDigest;
    m_database->markAsClean();
    return true;
}

bool ChildSession::backupEncrypted(QString* error)
{
    *error = QStringLiteral("backup_failed");
    QFile source(m_vaultPath);
    struct stat info{};
    if (!source.open(QIODevice::ReadOnly) || ::fstat(source.handle(), &info) || !S_ISREG(info.st_mode)
        || info.st_nlink != 1 || (::geteuid() && info.st_uid != ::geteuid()) || (info.st_mode & 0022)) return false;
    QTemporaryFile backup(m_vaultPath + ".before-write-XXXXXX.kdbx");
    if (!backup.open()) return false;
    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!source.atEnd()) {
        const auto bytes = source.read(65536);
        if (bytes.isEmpty() || backup.write(bytes) != bytes.size()) return false;
        hash.addData(bytes);
    }
    // On Linux QTemporaryFile may remain anonymous until fileName() links it.
    if (hash.result() != m_fileDigest || !backup.flush() || backup.fileName().isEmpty()
        || ::fstat(backup.handle(), &info) || info.st_nlink != 1 || ::fsync(backup.handle())
        || !syncVaultDirectory(m_vaultPath)) return false;
    backup.setAutoRemove(false);
    error->clear();
    return true;
}

bool ChildSession::fileDigest(QByteArray* digest) const
{
    QFile file(m_vaultPath);
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!hash.addData(&file)) {
        return false;
    }

    *digest = hash.result();
    return digest->size() == 32;
}

void ChildSession::rollbackCreatedEntry(Entry* entry)
{
    if (!entry) {
        return;
    }

    Group* parent = entry->group();
    const TimeInfo parentTimeBefore = parent ? parent->timeInfo() : TimeInfo();
    const QList<DeletedObject> deletionsBefore = m_database ? m_database->deletedObjects() : QList<DeletedObject>();

    // Entry's destructor removes itself from its group and records a deleted
    // object.  Neither belongs in the rolled-back in-memory database, so put
    // the tombstones and times back exactly as they were.
    delete entry;

    if (parent) {
        parent->setTimeInfo(parentTimeBefore);
    }
    if (m_database) {
        m_database->setDeletedObjects(deletionsBefore);
    }
}
