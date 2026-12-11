#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QtTest>

#include "backend.h"
#include "filepicker.h"
#include "qrprovider.h"
#include "theme.h"
#include "translator.h"

namespace {

bool write(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

int lines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    write(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                       + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

class FakeFilePicker : public FilePicker {
public:
    QString nextPath;
    bool defer = false;
    std::function<void(const QString &path, const QString &error)> pendingDone;

    void pickOpenFile(const QString &, const QString &, const QStringList &,
                      std::function<void(const QString &path, const QString &error)> done) override {
        if (defer) {
            pendingDone = std::move(done);
            return;
        }
        if (done)
            done(nextPath, {});
    }

    void completeDeferred(const QString &path, const QString &error = {}) {
        auto cb = std::move(pendingDone);
        pendingDone = nullptr;
        if (cb)
            cb(path, error);
    }
};

// Minimal in-process mock `ocd` IPC server speaking OC's exact NDJSON protocol.
class MockOcdServer : public QObject {
    Q_OBJECT

public:
    explicit MockOcdServer(const QString &socketPath, QObject *parent = nullptr) : QObject(parent) {
        QLocalServer::removeServer(socketPath);
        m_listening = m_server.listen(socketPath);
        connect(&m_server, &QLocalServer::newConnection, this, &MockOcdServer::onNewConnection);
    }

    bool isListening() const { return m_listening; }
    bool failNextSendText = false;
    QList<QJsonObject> receivedCommands;

    void pushEvent(const QJsonObject &event) {
        if (!m_client)
            return;
        QByteArray line = QJsonDocument(event).toJson(QJsonDocument::Compact);
        line.append('\n');
        m_client->write(line);
        m_client->flush();
    }

private slots:
    void onNewConnection() {
        m_client = m_server.nextPendingConnection();
        connect(m_client, &QLocalSocket::readyRead, this, &MockOcdServer::onReadyRead);
    }

    void onReadyRead() {
        m_buf.append(m_client->readAll());
        int nl = -1;
        while ((nl = m_buf.indexOf('\n')) >= 0) {
            const QByteArray line = m_buf.left(nl).trimmed();
            m_buf.remove(0, nl + 1);
            if (line.isEmpty())
                continue;
            const QJsonObject req = QJsonDocument::fromJson(line).object();
            receivedCommands.append(req);
            respond(req);
        }
    }

private:
    void sendResp(qint64 id, const QJsonObject &data) {
        QJsonObject resp{{"id", id}, {"ok", true}, {"data", data}};
        QByteArray line = QJsonDocument(resp).toJson(QJsonDocument::Compact);
        line.append('\n');
        m_client->write(line);
        m_client->flush();
    }

    void respond(const QJsonObject &req) {
        const qint64 id = static_cast<qint64>(req.value("id").toDouble());
        const QString cmd = req.value("cmd").toString();

        if (cmd == "subscribe" || cmd == "mark_read" || cmd == "revoke_media_permit"
            || cmd == "accept_invite" || cmd == "create_group" || cmd == "approve_contact") {
            sendResp(id, QJsonObject{{"type", "ok"}});
            return;
        }
        if (cmd == "list_mailboxes") {
            QJsonArray mbs;
            mbs.append(QJsonObject{
                {"mailbox_id", "primary"},
                {"profile", "alice"},
                {"device_id", "0196a8d0-0000-7000-8000-000000000001"},
                {"mailbox_url", "https://chat.example.org"},
                {"connection", "connected"},
                {"total_unread", 1},
            });
            sendResp(id, QJsonObject{{"type", "mailboxes"}, {"mailboxes", mbs}});
            return;
        }
        if (cmd == "list_conversations") {
            QJsonArray convs;
            convs.append(QJsonObject{
                {"mailbox_id", "primary"},
                {"conversation_id", "conv-bob"},
                {"kind", "dm"},
                {"title", "bob"},
                {"members", QJsonArray{"alice", "bob"}},
                {"active", true},
                {"verified", false},
                {"unread_count", 1},
                {"last_message_preview", "Hello from Bob"},
                {"last_event_at_ms", 1760000000000.0},
            });
            convs.append(QJsonObject{
                {"mailbox_id", "primary"},
                {"conversation_id", "conv-carol"},
                {"kind", "dm"},
                {"title", "carol"},
                {"members", QJsonArray{"alice", "carol"}},
                {"active", true},
                {"verified", true},
                {"unread_count", 0},
                {"last_message_preview", "Hi Carol"},
                {"last_event_at_ms", 1759999999000.0},
            });
            sendResp(id, QJsonObject{{"type", "conversations"}, {"conversations", convs}});
            return;
        }
        if (cmd == "get_messages") {
            QJsonArray msgs;
            msgs.append(QJsonObject{
                {"seq", 1},
                {"id", "msg-1"},
                {"conversation_id", "conv-bob"},
                {"sender", "bob"},
                {"outgoing", false},
                {"kind", "text"},
                {"body", "Hello from Bob"},
                {"status", "delivered"},
                {"timestamp_ms", 1760000000000.0},
            });
            sendResp(id, QJsonObject{{"type", "messages"}, {"messages", msgs}});
            return;
        }
        if (cmd == "list_peer_devices") {
            QJsonArray devs;
            devs.append(QJsonObject{
                {"device_id", "dev-bob-1"},
                {"fingerprint", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
                {"trusted", false},
            });
            sendResp(id, QJsonObject{
                {"type", "peer_devices"},
                {"peer", "bob"},
                {"roster_seq", 2},
                {"devices", devs},
            });
            return;
        }
        if (cmd == "list_media_permits") {
            sendResp(id, QJsonObject{
                {"type", "permits"},
                {"granted_by_me", QJsonArray{}},
                {"granted_to_me", QJsonArray{}},
            });
            return;
        }
        if (cmd == "send_text") {
            if (failNextSendText) {
                failNextSendText = false;
                QJsonObject resp{
                    {"id", id},
                    {"ok", false},
                    {"error", "text exceeds 16000 byte limit"},
                };
                QByteArray line = QJsonDocument(resp).toJson(QJsonDocument::Compact);
                line.append('\n');
                m_client->write(line);
                m_client->flush();
                return;
            }
            sendResp(id, QJsonObject{{"type", "queued"}, {"id", "msg-out-1"}});
            return;
        }
        if (cmd == "send_media") {
            sendResp(id, QJsonObject{{"type", "queued"}, {"id", "msg-media-out-1"}});
            return;
        }
        if (cmd == "download_media") {
            sendResp(id, QJsonObject{
                {"type", "media_saved"},
                {"message_id", req.value("message_id").toString()},
                {"path", "/tmp/oc-download-test.jpg"},
                {"filename", "photo.jpg"},
                {"mime_type", "image/jpeg"},
                {"size_bytes", 1024},
            });
            return;
        }
        if (cmd == "issue_invite_code") {
            sendResp(id, QJsonObject{
                {"type", "invite_code"},
                {"token", "oc-invite-test-token-1234"},
                {"expires_at", 1760086400},
            });
            return;
        }
        if (cmd == "verify_device") {
            sendResp(id, QJsonObject{
                {"type", "device_fingerprint"},
                {"peer", req.value("peer").toString()},
                {"device_id", req.value("device_id").toString()},
                {"fingerprint", req.value("expected_fingerprint").toString()},
                {"trusted", true},
            });
            return;
        }
        if (cmd == "grant_media_permit") {
            sendResp(id, QJsonObject{
                {"type", "permit"},
                {"permit_id", "permit-1"},
                {"grantor", "alice"},
                {"sender", req.value("sender").toString()},
                {"epoch", 1},
                {"allow_file", req.value("allow_file").toBool()},
                {"allow_voice", req.value("allow_voice").toBool()},
                {"online_only", req.value("online_only").toBool()},
                {"created_at", 1760000000},
            });
            return;
        }
        if (cmd == "erase_conversation") {
            sendResp(id, QJsonObject{
                {"type", "erased"},
                {"messages_deleted", 2},
                {"files_shredded", 0},
            });
            return;
        }
        sendResp(id, QJsonObject{{"type", "ok"}});
    }

    QLocalServer m_server;
    bool m_listening = false;
    QLocalSocket *m_client = nullptr;
    QByteArray m_buf;
};

} // namespace

class OCTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void qrProviderRendersValidImage() {
        const QImage img = QrImageProvider::renderQr("oc-invite-sample-token-123456", 200);
        QVERIFY(!img.isNull());
        QVERIFY(img.width() >= 100);
        QCOMPARE(img.width(), img.height());
    }

    void backendTalksToMockOcdOverUnixSocket() {
        QTemporaryDir dir;
        const QString sock = dir.filePath("daemon.sock");
        MockOcdServer server(sock);
        QVERIFY(server.isListening());
        FakeFilePicker picker;
        picker.nextPath = dir.filePath("photo.jpg");

        Backend backend(sock, &picker, false);
        QTRY_VERIFY(backend.daemonConnected());
        QTRY_COMPARE(backend.connectionState(), QString("connected"));
        QTRY_COMPARE(backend.mailboxes().size(), 1);
        QTRY_COMPARE(backend.filteredConversations().size(), 2);
        QCOMPARE(backend.totalUnread(), 1);

        // Select conversation and verify messages, mark_read, and peer devices load.
        backend.selectConversation("primary", "conv-bob");
        QTRY_COMPARE(backend.messages().size(), 1);
        QTRY_COMPARE(backend.peerDevices().size(), 1);
        QTRY_COMPARE(backend.totalUnread(), 0);

        // Send text and verify mailbox_id + conversation_id are forwarded explicitly.
        backend.sendText("Hi Bob!");
        QTRY_VERIFY(std::any_of(server.receivedCommands.cbegin(), server.receivedCommands.cend(),
                                [](const QJsonObject &o) {
                                    return o.value("cmd").toString() == "send_text"
                                           && o.value("mailbox_id").toString() == "primary"
                                           && o.value("conversation_id").toString() == "conv-bob"
                                           && o.value("text").toString() == "Hi Bob!";
                                }));

        // Live push event: incoming message & delivery status update.
        server.pushEvent(QJsonObject{
            {"event", "message_received"},
            {"mailbox_id", "primary"},
            {"conversation_id", "conv-bob"},
            {"message", QJsonObject{
                {"seq", 2},
                {"id", "msg-out-1"},
                {"conversation_id", "conv-bob"},
                {"sender", "alice"},
                {"outgoing", true},
                {"kind", "text"},
                {"body", "Hi Bob!"},
                {"status", "sent"},
                {"timestamp_ms", 1760000001000.0},
            }},
        });
        QTRY_COMPARE(backend.messages().size(), 2);
        QCOMPARE(backend.messages().last().toMap().value("status").toString(), QString("sent"));

        server.pushEvent(QJsonObject{
            {"event", "message_status"},
            {"mailbox_id", "primary"},
            {"conversation_id", "conv-bob"},
            {"id", "msg-out-1"},
            {"status", "delivered"},
        });
        QTRY_COMPARE(backend.messages().last().toMap().value("status").toString(), QString("delivered"));

        // File picker + media send + download + invite code + verify + erase.
        backend.pickAndSendFile();
        QTRY_VERIFY(std::any_of(server.receivedCommands.cbegin(), server.receivedCommands.cend(),
                                [](const QJsonObject &o) {
                                    return o.value("cmd").toString() == "send_media"
                                           && o.value("kind").toString() == "file"
                                           && o.value("mailbox_id").toString() == "primary";
                                }));

        backend.downloadMedia("msg-media-1");
        QTRY_VERIFY(backend.statusMessage().contains("/tmp/oc-download-test.jpg"));

        backend.issueInviteCode("primary");
        QTRY_COMPARE(backend.lastInviteToken(), QString("oc-invite-test-token-1234"));

        backend.verifyDevice("primary", "bob", "dev-bob-1",
                             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        QTRY_VERIFY(backend.statusMessage().contains("bob"));

        backend.eraseSelectedConversation();
        QTRY_COMPARE(backend.messages().size(), 0);

        // Device alert push event surfaces cleanly.
        server.pushEvent(QJsonObject{
            {"event", "device_alert"},
            {"peer", "bob"},
            {"reason", "new unverified device"},
            {"device_id", "dev-bob-2"},
            {"fingerprint", "aaaa"},
        });
        QTRY_COMPARE(backend.activeAlert().value("peer").toString(), QString("bob"));
    }

    void thirdEyeRegressionsPickerBindingDraftIsolationAndImmediateOutgoingBubble() {
        QTemporaryDir dir;
        const QString sock = dir.filePath("daemon.sock");
        MockOcdServer server(sock);
        QVERIFY(server.isListening());
        FakeFilePicker picker;
        picker.defer = true;

        Backend backend(sock, &picker, false);
        QTRY_VERIFY(backend.daemonConnected());
        QTRY_COMPARE(backend.filteredConversations().size(), 2);

        // 1. P1 #1: Open file picker in Bob's chat, switch to Carol before finishing ->
        //    MUST cancel and NEVER send Carol Bob's file! Same for voice picker!
        backend.selectConversation("primary", "conv-bob");
        QTRY_COMPARE(backend.messages().size(), 1);

        backend.pickAndSendFile();
        backend.selectConversation("primary", "conv-carol");
        picker.completeDeferred(dir.filePath("for-bob-only.png"));
        QVERIFY(backend.statusIsError());
        QVERIFY(backend.statusMessage().contains("changed", Qt::CaseInsensitive));

        backend.pickAndSendVoice();
        backend.selectConversation("primary", "conv-bob");
        picker.completeDeferred(dir.filePath("for-carol-only.opus"));
        QVERIFY(backend.statusIsError());

        QTest::qWait(80);
        const bool anyMediaSent = std::any_of(
            server.receivedCommands.cbegin(), server.receivedCommands.cend(),
            [](const QJsonObject &o) { return o.value("cmd").toString() == "send_media"; });
        QVERIFY2(!anyMediaSent, "Attachment picker sent media after conversation changed!");

        // 2. P1 #3: Drafts stay isolated per conversation and survive failed sends!
        backend.selectConversation("primary", "conv-bob");
        backend.setCurrentDraft("Draft strictly for Bob");
        QCOMPARE(backend.currentDraft(), QString("Draft strictly for Bob"));

        backend.selectConversation("primary", "conv-carol");
        QCOMPARE(backend.currentDraft(), QString(""));
        backend.setCurrentDraft("Draft for Carol");

        backend.selectConversation("primary", "conv-bob");
        QCOMPARE(backend.currentDraft(), QString("Draft strictly for Bob"));
        QTRY_COMPARE(backend.messages().size(), 1);

        // Failed send (e.g. oversized draft rejected by ocd) MUST NOT erase Bob's draft!
        server.failNextSendText = true;
        backend.submitCurrentDraft();
        QTRY_VERIFY(backend.statusIsError());
        QCOMPARE(backend.currentDraft(), QString("Draft strictly for Bob"));

        // 3. P1 #4: Accepted send clears Bob's draft AND immediately inserts the outgoing
        //    bubble (even before any push event), then updates that exact bubble on MessageStatus!
        const int beforeMsgs = backend.messages().size();
        backend.submitCurrentDraft();
        QTRY_COMPARE(backend.currentDraft(), QString(""));
        QTRY_COMPARE(backend.messages().size(), beforeMsgs + 1);
        QCOMPARE(backend.messages().last().toMap().value("id").toString(), QString("msg-out-1"));
        QCOMPARE(backend.messages().last().toMap().value("status").toString(), QString("queued"));

        server.pushEvent(QJsonObject{
            {"event", "message_status"},
            {"mailbox_id", "primary"},
            {"conversation_id", "conv-bob"},
            {"id", "msg-out-1"},
            {"status", "delivered"},
        });
        QTRY_COMPARE(backend.messages().last().toMap().value("status").toString(), QString("delivered"));
        QCOMPARE(backend.messages().size(), beforeMsgs + 1);
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                         "theme_type = \"dark\"\n"
                                                         "accent = \"#112233\"\n"
                                                         "bg = #fafafa # paper\n"
                                                         "foreground = '#202020'\n"
                                                         "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(lines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(lines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(write(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(write(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(write(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "ru\n"));
        QVERIFY(write(dir.path() + "/en.json", R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                                                   "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(write(dir.path() + "/ru.json", R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void windowLoadsAnswersKeyboardAndAdaptsToPhoneWidth() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());
        Backend backend({}, nullptr, true);

        QQmlApplicationEngine engine;
        engine.addImageProvider("qr", new QrImageProvider);
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        // Desktop two-pane mode: both sidebar and chat pane visible.
        auto *sidebar = item(window->contentItem(), "sidebar");
        auto *chatPane = item(window->contentItem(), "chatPane");
        QVERIFY(sidebar && sidebar->isVisible());
        QVERIFY(chatPane && chatPane->isVisible());

        // Highlighted Send button caption reads on the accent (black on fallback yellow).
        auto *sendBtn = item(window->contentItem(), "sendButton");
        QVERIFY(sendBtn);
        QCOMPARE(sendBtn->property("contentItem").value<QQuickItem *>()->property("color").value<QColor>(),
                 theme.accentForeground());

        // Sending a message from the composer appends to the demo thread and enforces PlainText.
        const int beforeCount = backend.messages().size();
        auto *composer = item(window->contentItem(), "composerField");
        QVERIFY(composer);
        composer->forceActiveFocus();
        for (const QChar ch : QString("<img src=x>Testing?"))
            QTest::keyClick(window, ch.toLatin1());
        // '?' while typing must NOT open the help overlay!
        auto *help = window->findChild<QObject *>("help");
        QVERIFY(help && !help->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_COMPARE(backend.messages().size(), beforeCount + 1);
        QTRY_COMPARE(composer->property("text").toString(), QString(""));

        // Verify every rendered messageBody Label strictly uses Text.PlainText (blocks remote image loads).
        auto *msgBody = item(window->contentItem(), "messageBody");
        QVERIFY(msgBody);
        QCOMPARE(msgBody->property("textFormat").toInt(), int(Qt::PlainText));

        // Help overlay opens on F1 and closes on Escape.
        QTest::keyClick(window, Qt::Key_F1);
        QTRY_VERIFY(help->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        // Narrow phone width (390x844) switches to single-pane navigation.
        window->resize(390, 844);
        QTRY_VERIFY(!sidebar->isVisible());
        QVERIFY(chatPane->isVisible());
        auto *backBtn = item(window->contentItem(), "backButton");
        QVERIFY(backBtn && backBtn->isVisible());
        backend.clearSelection();
        QTRY_VERIFY(sidebar->isVisible());
        QVERIFY(!chatPane->isVisible());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }
};

QTEST_MAIN(OCTests)
#include "oc-app_tests.moc"
