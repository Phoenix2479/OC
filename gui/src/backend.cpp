#include "backend.h"

#include <QClipboard>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>
#include <algorithm>

#include "filepicker.h"

namespace {

constexpr int kMaxReconnectDelayMs = 5000;
constexpr int kMaxIpcLineBytes = 1024 * 1024;

QString compositeKey(const QString &mailboxId, const QString &other) {
    return mailboxId + '\n' + other;
}

QVariantMap parseConversation(const QJsonObject &obj) {
    QVariantMap map;
    map.insert("mailboxId", obj.value("mailbox_id").toString());
    map.insert("conversationId", obj.value("conversation_id").toString());
    map.insert("kind", obj.value("kind").toString());
    map.insert("title", obj.value("title").toString());
    QStringList members;
    for (const QJsonValue &v : obj.value("members").toArray())
        members << v.toString();
    map.insert("members", members);
    map.insert("email", obj.value("email").toString());
    map.insert("active", obj.value("active").toBool(true));
    map.insert("verified", obj.value("verified").toBool(false));
    map.insert("unreadCount", obj.value("unread_count").toInt(0));
    map.insert("lastMessagePreview", obj.value("last_message_preview").toString());
    map.insert("lastEventAtMs", static_cast<qlonglong>(obj.value("last_event_at_ms").toDouble(0)));
    return map;
}

QVariantMap parseMessage(const QJsonObject &obj) {
    QVariantMap map;
    map.insert("seq", static_cast<qlonglong>(obj.value("seq").toDouble(0)));
    map.insert("id", obj.value("id").toString());
    map.insert("conversationId", obj.value("conversation_id").toString());
    map.insert("sender", obj.value("sender").toString());
    map.insert("outgoing", obj.value("outgoing").toBool(false));
    map.insert("kind", obj.value("kind").toString("text"));
    map.insert("body", obj.value("body").toString());
    map.insert("status", obj.value("status").toString("sent"));
    map.insert("timestampMs", static_cast<qlonglong>(obj.value("timestamp_ms").toDouble(0)));
    map.insert("replyTo", obj.value("reply_to").toString());
    return map;
}

QVariantMap parseMailbox(const QJsonObject &obj) {
    QVariantMap map;
    map.insert("mailboxId", obj.value("mailbox_id").toString());
    map.insert("profile", obj.value("profile").toString());
    map.insert("deviceId", obj.value("device_id").toString());
    map.insert("mailboxUrl", obj.value("mailbox_url").toString());
    map.insert("connection", obj.value("connection").toString("offline"));
    map.insert("totalUnread", obj.value("total_unread").toInt(0));
    if (obj.contains("cert_days_remaining") && !obj.value("cert_days_remaining").isNull())
        map.insert("certDaysRemaining", obj.value("cert_days_remaining").toInt());
    map.insert("certWarning", obj.value("cert_warning").toString());
    return map;
}

} // namespace

Backend::Backend(const QString &socketPath, FilePicker *filePicker, bool demoMode, QObject *parent)
    : QObject(parent),
      m_socketPath(socketPath.isEmpty() ? defaultSocketPath() : socketPath),
      m_filePicker(filePicker),
      m_demoMode(demoMode) {
    if (m_demoMode) {
        loadDemoData();
        return;
    }

    m_reconnectTimer.setSingleShot(true);
    connect(&m_reconnectTimer, &QTimer::timeout, this, &Backend::attemptConnect);
    connect(&m_socket, &QLocalSocket::connected, this, &Backend::onSocketConnected);
    connect(&m_socket, &QLocalSocket::disconnected, this, &Backend::onSocketDisconnected);
    connect(&m_socket, &QLocalSocket::readyRead, this, &Backend::onSocketReadyRead);
    connect(&m_socket, &QLocalSocket::errorOccurred, this, &Backend::onSocketError);

    attemptConnect();
}

Backend::~Backend() {
    m_reconnectTimer.stop();
    m_socket.disconnect(this);
    if (m_socket.state() != QLocalSocket::UnconnectedState)
        m_socket.abort();
}

QString Backend::defaultSocketPath() {
    if (const QString overridePath = qEnvironmentVariable("OC_DAEMON_SOCKET"); !overridePath.isEmpty())
        return overridePath;
    if (const QString runtimeDir = qEnvironmentVariable("XDG_RUNTIME_DIR"); !runtimeDir.isEmpty())
        return QDir(runtimeDir).filePath("oc/daemon.sock");
    return QDir::temp().filePath("oc/daemon.sock");
}

QVariantList Backend::filteredConversations() const {
    const QString needle = m_searchQuery.trimmed();
    QVariantList out;
    out.reserve(m_conversations.size());
    for (const QVariant &v : m_conversations) {
        const QVariantMap c = v.toMap();
        if (!m_mailboxFilter.isEmpty() && c.value("mailboxId").toString() != m_mailboxFilter)
            continue;
        if (!needle.isEmpty()) {
            const QString title = c.value("title").toString();
            const QString preview = c.value("lastMessagePreview").toString();
            const QString email = c.value("email").toString();
            const QString mailbox = c.value("mailboxId").toString();
            if (!title.contains(needle, Qt::CaseInsensitive)
                && !preview.contains(needle, Qt::CaseInsensitive)
                && !email.contains(needle, Qt::CaseInsensitive)
                && !mailbox.contains(needle, Qt::CaseInsensitive)) {
                continue;
            }
        }
        out.append(c);
    }
    return out;
}

QVariantMap Backend::selectedConversation() const {
    if (m_selectedConversationId.isEmpty())
        return {};
    for (const QVariant &v : m_conversations) {
        const QVariantMap c = v.toMap();
        if (c.value("mailboxId").toString() == m_selectedMailboxId
            && c.value("conversationId").toString() == m_selectedConversationId) {
            return c;
        }
    }
    return {};
}

QString Backend::currentDraft() const {
    if (m_selectedConversationId.isEmpty())
        return {};
    return m_drafts.value(compositeKey(m_selectedMailboxId, m_selectedConversationId));
}

void Backend::setSearchQuery(const QString &query) {
    if (m_searchQuery == query)
        return;
    m_searchQuery = query;
    emit searchQueryChanged();
    emit conversationsChanged();
}

void Backend::setMailboxFilter(const QString &mailboxId) {
    if (m_mailboxFilter == mailboxId)
        return;
    m_mailboxFilter = mailboxId;
    emit mailboxFilterChanged();
    emit conversationsChanged();
}

void Backend::setCurrentDraft(const QString &draft) {
    if (m_selectedConversationId.isEmpty())
        return;
    const QString key = compositeKey(m_selectedMailboxId, m_selectedConversationId);
    if (m_drafts.value(key) == draft)
        return;
    if (draft.isEmpty())
        m_drafts.remove(key);
    else
        m_drafts.insert(key, draft);
    emit currentDraftChanged();
}

void Backend::reconnect() {
    if (m_demoMode)
        return;
    m_reconnectTimer.stop();
    m_reconnectDelayMs = 400;
    if (m_socket.state() != QLocalSocket::UnconnectedState)
        m_socket.abort();
    attemptConnect();
}

void Backend::refresh() {
    if (m_demoMode)
        return;
    if (!m_daemonConnected) {
        reconnect();
        return;
    }

    sendRequest({}, QJsonObject{{"cmd", "list_mailboxes"}},
                [this](bool ok, const QJsonObject &data, const QString &err) {
                    if (!ok) {
                        setStatus(err, true);
                        return;
                    }
                    QVariantList list;
                    for (const QJsonValue &v : data.value("mailboxes").toArray()) {
                        QVariantMap mb = parseMailbox(v.toObject());
                        list.append(mb);
                        fetchPermitsForMailbox(mb.value("mailboxId").toString());
                    }
                    m_mailboxes = list;
                    if (m_activeMailboxId.isEmpty() && !m_mailboxes.isEmpty())
                        m_activeMailboxId = m_mailboxes.constFirst().toMap().value("mailboxId").toString();
                    recomputeAggregates();
                    emit stateChanged();
                });

    sendRequest({}, QJsonObject{{"cmd", "list_conversations"}},
                [this](bool ok, const QJsonObject &data, const QString &err) {
                    if (!ok) {
                        setStatus(err, true);
                        return;
                    }
                    QVariantList list;
                    for (const QJsonValue &v : data.value("conversations").toArray())
                        list.append(parseConversation(v.toObject()));
                    m_conversations = list;
                    sortConversations();
                    recomputeAggregates();
                    emit conversationsChanged();
                    emit stateChanged();
                    if (!m_selectedConversationId.isEmpty()) {
                        if (selectedConversation().isEmpty()) {
                            clearSelection();
                        } else {
                            emit selectionChanged();
                            updateSelectedPeerPermit();
                        }
                    }
                });
}

void Backend::selectConversation(const QString &mailboxId, const QString &conversationId) {
    if (conversationId.isEmpty())
        return;
    const bool changed = (m_selectedMailboxId != mailboxId || m_selectedConversationId != conversationId);
    m_selectedMailboxId = mailboxId;
    m_selectedConversationId = conversationId;
    if (!mailboxId.isEmpty())
        m_activeMailboxId = mailboxId;

    if (m_demoMode) {
        for (int i = 0; i < m_conversations.size(); ++i) {
            QVariantMap c = m_conversations[i].toMap();
            if (c.value("mailboxId").toString() == mailboxId
                && c.value("conversationId").toString() == conversationId) {
                c.insert("unreadCount", 0);
                m_conversations[i] = c;
                break;
            }
        }
        m_messages = m_demoMessages.value(compositeKey(mailboxId, conversationId));
        m_peerDevices.clear();
        m_peerRosterSeq = 3;
        const QString peer = selectedDmPeer();
        if (!peer.isEmpty()) {
            QVariantMap dev;
            dev.insert("deviceId", QString("0196a8d0-0000-7000-8000-%1").arg(peer.left(12), 12, QChar('0')));
            dev.insert("fingerprint", "9f42c1a87e0b3d5411c298f3a7d06b4e2219c0f4d8b7e6a15c3d902f4b8a1e77");
            dev.insert("trusted", selectedConversation().value("verified").toBool());
            dev.insert("alertReason", QString());
            m_peerDevices.append(dev);
        }
        recomputeAggregates();
        updateSelectedPeerPermit();
        emit selectionChanged();
        emit currentDraftChanged();
        emit messagesChanged();
        emit peerDevicesChanged();
        emit conversationsChanged();
        emit stateChanged();
        return;
    }

    if (changed) {
        m_messages.clear();
        m_peerDevices.clear();
        m_peerRosterSeq = 0;
        emit selectionChanged();
        emit currentDraftChanged();
        emit messagesChanged();
        emit peerDevicesChanged();
    }
    updateSelectedPeerPermit();

    QJsonObject getCmd;
    getCmd.insert("cmd", "get_messages");
    getCmd.insert("conversation_id", conversationId);
    getCmd.insert("limit", 100);
    sendRequest(mailboxId, getCmd, [this, mailboxId, conversationId](bool ok, const QJsonObject &data, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        if (m_selectedMailboxId != mailboxId || m_selectedConversationId != conversationId)
            return;
        QVariantList msgs;
        for (const QJsonValue &v : data.value("messages").toArray())
            msgs.append(parseMessage(v.toObject()));
        m_messages = msgs;
        emit messagesChanged();
    });

    QJsonObject markCmd;
    markCmd.insert("cmd", "mark_read");
    markCmd.insert("conversation_id", conversationId);
    sendRequest(mailboxId, markCmd, [this, mailboxId, conversationId](bool ok, const QJsonObject &, const QString &) {
        if (!ok)
            return;
        for (int i = 0; i < m_conversations.size(); ++i) {
            QVariantMap c = m_conversations[i].toMap();
            if (c.value("mailboxId").toString() == mailboxId
                && c.value("conversationId").toString() == conversationId) {
                if (c.value("unreadCount").toInt() != 0) {
                    c.insert("unreadCount", 0);
                    m_conversations[i] = c;
                    recomputeAggregates();
                    emit conversationsChanged();
                    emit stateChanged();
                }
                break;
            }
        }
    });

    refreshPeerDevices();
}

void Backend::selectConversationByIndex(int filteredIndex) {
    const QVariantList visible = filteredConversations();
    if (filteredIndex < 0 || filteredIndex >= visible.size())
        return;
    const QVariantMap c = visible.at(filteredIndex).toMap();
    selectConversation(c.value("mailboxId").toString(), c.value("conversationId").toString());
}

void Backend::selectAdjacentConversation(int delta) {
    const QVariantList visible = filteredConversations();
    if (visible.isEmpty())
        return;
    int current = -1;
    for (int i = 0; i < visible.size(); ++i) {
        const QVariantMap c = visible.at(i).toMap();
        if (c.value("mailboxId").toString() == m_selectedMailboxId
            && c.value("conversationId").toString() == m_selectedConversationId) {
            current = i;
            break;
        }
    }
    const int next = current < 0 ? (delta >= 0 ? 0 : visible.size() - 1)
                                 : qBound(0, current + delta, visible.size() - 1);
    selectConversationByIndex(next);
}

void Backend::clearSelection() {
    if (m_selectedConversationId.isEmpty())
        return;
    m_selectedMailboxId.clear();
    m_selectedConversationId.clear();
    m_messages.clear();
    m_peerDevices.clear();
    m_peerRosterSeq = 0;
    m_selectedPeerPermit.clear();
    emit selectionChanged();
    emit currentDraftChanged();
    emit messagesChanged();
    emit peerDevicesChanged();
    emit permitChanged();
}

void Backend::submitCurrentDraft() {
    sendText(currentDraft());
}

void Backend::sendText(const QString &text) {
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty() || m_selectedConversationId.isEmpty())
        return;

    const QString targetMailbox = m_selectedMailboxId;
    const QString targetConversation = m_selectedConversationId;
    const QString key = compositeKey(targetMailbox, targetConversation);

    if (m_demoMode) {
        QVariantMap msg;
        msg.insert("seq", static_cast<qlonglong>(m_messages.size() + 100));
        msg.insert("id", QString("demo-msg-%1").arg(QDateTime::currentMSecsSinceEpoch()));
        msg.insert("conversationId", targetConversation);
        msg.insert("sender", "you");
        msg.insert("outgoing", true);
        msg.insert("kind", "text");
        msg.insert("body", trimmed);
        msg.insert("status", "delivered");
        msg.insert("timestampMs", QDateTime::currentMSecsSinceEpoch());
        m_messages.append(msg);
        m_demoMessages[key] = m_messages;
        m_drafts.remove(key);
        updateConversationPreview(targetMailbox, targetConversation, trimmed,
                                  msg.value("timestampMs").toLongLong(), false);
        emit messagesChanged();
        emit currentDraftChanged();
        return;
    }

    m_sending = true;
    emit sendingChanged();

    QJsonObject cmd;
    cmd.insert("cmd", "send_text");
    cmd.insert("conversation_id", targetConversation);
    cmd.insert("text", trimmed);
    sendRequest(targetMailbox, cmd,
                [this, targetMailbox, targetConversation, key, trimmed](
                    bool ok, const QJsonObject &data, const QString &err) {
                    m_sending = false;
                    emit sendingChanged();
                    if (!ok) {
                        // Preserve the user's draft so they can edit and retry.
                        setStatus(err, true);
                        return;
                    }
                    // Clear the submitted draft only after the daemon confirms acceptance.
                    if (m_drafts.value(key).trimmed() == trimmed) {
                        m_drafts.remove(key);
                        if (m_selectedMailboxId == targetMailbox
                            && m_selectedConversationId == targetConversation) {
                            emit currentDraftChanged();
                        }
                    }
                    const QString queuedId = data.value("id").toString();
                    const qlonglong nowMs = QDateTime::currentMSecsSinceEpoch();
                    if (!queuedId.isEmpty()) {
                        const bool alreadyOpen = std::any_of(
                            m_messages.cbegin(), m_messages.cend(),
                            [&](const QVariant &v) { return v.toMap().value("id").toString() == queuedId; });
                        if (!alreadyOpen && m_selectedMailboxId == targetMailbox
                            && m_selectedConversationId == targetConversation) {
                            QVariantMap queuedMsg;
                            queuedMsg.insert("seq", static_cast<qlonglong>(m_messages.size() + 1));
                            queuedMsg.insert("id", queuedId);
                            queuedMsg.insert("conversationId", targetConversation);
                            queuedMsg.insert("sender", "you");
                            queuedMsg.insert("outgoing", true);
                            queuedMsg.insert("kind", "text");
                            queuedMsg.insert("body", trimmed);
                            queuedMsg.insert("status", "queued");
                            queuedMsg.insert("timestampMs", nowMs);
                            upsertOpenMessage(queuedMsg);
                        }
                        if (!alreadyOpen)
                            updateConversationPreview(targetMailbox, targetConversation, trimmed, nowMs, false);
                    }
                    clearStatus();
                });
}

void Backend::pickAndSendFile() {
    if (m_selectedConversationId.isEmpty())
        return;
    if (!m_filePicker) {
        setStatus(tr("File chooser is not available."), true);
        return;
    }
    const QString targetMailbox = m_selectedMailboxId;
    const QString targetConversation = m_selectedConversationId;
    m_filePicker->pickOpenFile(
        tr("Send Encrypted File"), tr("All Files"), QStringList{"*"},
        [this, targetMailbox, targetConversation](const QString &path, const QString &error) {
            if (!error.isEmpty()) {
                setStatus(error, true);
                return;
            }
            if (path.isEmpty())
                return;
            // Refuse to send if the user switched conversations while the portal was open.
            if (m_selectedMailboxId != targetMailbox || m_selectedConversationId != targetConversation) {
                setStatus(tr("Attachment cancelled because the active conversation changed."), true);
                return;
            }
            sendMediaFileTo(targetMailbox, targetConversation, "file", path);
        });
}

void Backend::pickAndSendVoice() {
    if (m_selectedConversationId.isEmpty())
        return;
    if (!m_filePicker) {
        setStatus(tr("File chooser is not available."), true);
        return;
    }
    const QString targetMailbox = m_selectedMailboxId;
    const QString targetConversation = m_selectedConversationId;
    m_filePicker->pickOpenFile(
        tr("Send Opus Voice Note"), tr("Opus Audio"), QStringList{"*.opus", "*.ogg"},
        [this, targetMailbox, targetConversation](const QString &path, const QString &error) {
            if (!error.isEmpty()) {
                setStatus(error, true);
                return;
            }
            if (path.isEmpty())
                return;
            // Refuse to send if the user switched conversations while the portal was open.
            if (m_selectedMailboxId != targetMailbox || m_selectedConversationId != targetConversation) {
                setStatus(tr("Attachment cancelled because the active conversation changed."), true);
                return;
            }
            sendMediaFileTo(targetMailbox, targetConversation, "voice", path);
        });
}

void Backend::sendMediaFile(const QString &kind, const QString &path, const QString &caption) {
    sendMediaFileTo(m_selectedMailboxId, m_selectedConversationId, kind, path, caption);
}

void Backend::sendMediaFileTo(const QString &mailboxId, const QString &conversationId,
                              const QString &kind, const QString &path, const QString &caption) {
    if (conversationId.isEmpty() || path.isEmpty())
        return;
    const QString name = QFileInfo(path).fileName();
    if (m_demoMode) {
        QVariantMap msg;
        msg.insert("seq", static_cast<qlonglong>(m_messages.size() + 100));
        msg.insert("id", QString("demo-media-%1").arg(QDateTime::currentMSecsSinceEpoch()));
        msg.insert("conversationId", conversationId);
        msg.insert("sender", "you");
        msg.insert("outgoing", true);
        msg.insert("kind", kind);
        msg.insert("body", QString("[%1] %2").arg(kind, name));
        msg.insert("status", "sent");
        msg.insert("timestampMs", QDateTime::currentMSecsSinceEpoch());
        if (m_selectedMailboxId == mailboxId && m_selectedConversationId == conversationId) {
            m_messages.append(msg);
            emit messagesChanged();
        }
        m_demoMessages[compositeKey(mailboxId, conversationId)] = m_messages;
        setStatus(tr("Queued encrypted attachment: %1").arg(name), false);
        return;
    }

    QJsonObject cmd;
    cmd.insert("cmd", "send_media");
    cmd.insert("conversation_id", conversationId);
    cmd.insert("kind", kind);
    cmd.insert("path", path);
    if (!caption.trimmed().isEmpty())
        cmd.insert("caption", caption.trimmed());

    sendRequest(mailboxId, cmd,
                [this, mailboxId, conversationId, kind, name](
                    bool ok, const QJsonObject &data, const QString &err) {
                    if (!ok) {
                        setStatus(err, true);
                        return;
                    }
                    const QString queuedId = data.value("id").toString();
                    const qlonglong nowMs = QDateTime::currentMSecsSinceEpoch();
                    if (!queuedId.isEmpty()
                        && m_selectedMailboxId == mailboxId
                        && m_selectedConversationId == conversationId) {
                        const bool alreadyOpen = std::any_of(
                            m_messages.cbegin(), m_messages.cend(),
                            [&](const QVariant &v) { return v.toMap().value("id").toString() == queuedId; });
                        if (!alreadyOpen) {
                            QVariantMap queuedMsg;
                            queuedMsg.insert("seq", static_cast<qlonglong>(m_messages.size() + 1));
                            queuedMsg.insert("id", queuedId);
                            queuedMsg.insert("conversationId", conversationId);
                            queuedMsg.insert("sender", "you");
                            queuedMsg.insert("outgoing", true);
                            queuedMsg.insert("kind", kind);
                            queuedMsg.insert("body", QString("[%1] %2").arg(kind, name));
                            queuedMsg.insert("status", "sent");
                            queuedMsg.insert("timestampMs", nowMs);
                            upsertOpenMessage(queuedMsg);
                        }
                    }
                    setStatus(tr("Queued encrypted attachment: %1").arg(name), false);
                });
}

void Backend::downloadMedia(const QString &messageId) {
    if (messageId.isEmpty())
        return;
    if (m_demoMode) {
        setStatus(tr("Saved attachment (0600, never auto-opened) to ~/Downloads/oc-sample.jpg"), false);
        return;
    }

    QJsonObject cmd;
    cmd.insert("cmd", "download_media");
    cmd.insert("message_id", messageId);
    sendRequest(m_selectedMailboxId, cmd, [this](bool ok, const QJsonObject &data, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        const QString savedPath = data.value("path").toString();
        setStatus(tr("Saved encrypted attachment (0600): %1").arg(savedPath), false);
    });
}

void Backend::issueInviteCode(const QString &mailboxId) {
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        m_lastInviteToken = "oc-invite-demo-4f9b2e8c71a0d3f5a912c8e7b4410d2a";
        m_lastInviteExpiresAt = QDateTime::currentSecsSinceEpoch() + 86400;
        emit inviteChanged();
        setStatus(tr("Invite code generated."), false);
        return;
    }
    sendRequest(mb, QJsonObject{{"cmd", "issue_invite_code"}},
                [this](bool ok, const QJsonObject &data, const QString &err) {
                    if (!ok) {
                        setStatus(err, true);
                        return;
                    }
                    m_lastInviteToken = data.value("token").toString();
                    m_lastInviteExpiresAt = static_cast<qint64>(data.value("expires_at").toDouble(0));
                    emit inviteChanged();
                    setStatus(tr("Invite code generated."), false);
                });
}

void Backend::acceptInvite(const QString &mailboxId, const QString &token) {
    const QString trimmed = token.trimmed();
    if (trimmed.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        setStatus(tr("Invite accepted."), false);
        return;
    }
    QJsonObject cmd;
    cmd.insert("cmd", "accept_invite");
    cmd.insert("token", trimmed);
    sendRequest(mb, cmd, [this](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        setStatus(tr("Invite accepted."), false);
        refresh();
    });
}

void Backend::inviteEmail(const QString &mailboxId, const QString &email) {
    const QString trimmed = email.trimmed();
    if (trimmed.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        setStatus(tr("Email invite queued for %1.").arg(trimmed), false);
        return;
    }
    QJsonObject cmd;
    cmd.insert("cmd", "invite_email");
    cmd.insert("email", trimmed);
    sendRequest(mb, cmd, [this, trimmed](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        setStatus(tr("Email invite queued for %1.").arg(trimmed), false);
    });
}

void Backend::createGroup(const QString &mailboxId, const QString &name, const QString &membersCsv) {
    const QString groupName = name.trimmed();
    if (groupName.isEmpty())
        return;
    QJsonArray members;
    for (const QString &part : membersCsv.split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts))
        members.append(part.trimmed());
    if (members.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        setStatus(tr("Created group \"%1\".").arg(groupName), false);
        return;
    }
    QJsonObject cmd;
    cmd.insert("cmd", "create_group");
    cmd.insert("name", groupName);
    cmd.insert("members", members);
    sendRequest(mb, cmd, [this, groupName](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        setStatus(tr("Created group \"%1\".").arg(groupName), false);
        refresh();
    });
}

void Backend::approveContact(const QString &mailboxId, const QString &peer) {
    const QString p = peer.trimmed();
    if (p.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        setStatus(tr("Approved %1.").arg(p), false);
        return;
    }
    QJsonObject cmd;
    cmd.insert("cmd", "approve_contact");
    cmd.insert("peer", p);
    sendRequest(mb, cmd, [this, p](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        setStatus(tr("Approved %1.").arg(p), false);
        refresh();
    });
}

void Backend::refreshPeerDevices() {
    const QString peer = selectedDmPeer();
    if (peer.isEmpty() || m_demoMode) {
        if (peer.isEmpty()) {
            m_peerDevices.clear();
            m_peerRosterSeq = 0;
            emit peerDevicesChanged();
        }
        return;
    }

    const QString mb = m_selectedMailboxId;
    QJsonObject cmd;
    cmd.insert("cmd", "list_peer_devices");
    cmd.insert("peer", peer);
    sendRequest(mb, cmd, [this, mb, peer](bool ok, const QJsonObject &data, const QString &) {
        if (!ok || m_selectedMailboxId != mb || selectedDmPeer() != peer)
            return;
        m_peerRosterSeq = data.value("roster_seq").toInt(0);
        QVariantList devices;
        for (const QJsonValue &v : data.value("devices").toArray()) {
            const QJsonObject obj = v.toObject();
            QVariantMap d;
            d.insert("deviceId", obj.value("device_id").toString());
            d.insert("fingerprint", obj.value("fingerprint").toString());
            d.insert("trusted", obj.value("trusted").toBool(false));
            d.insert("alertReason", obj.value("alert_reason").toString());
            devices.append(d);
        }
        m_peerDevices = devices;
        emit peerDevicesChanged();
    });
}

void Backend::verifyDevice(const QString &mailboxId, const QString &peer,
                           const QString &deviceId, const QString &expectedFingerprint) {
    if (peer.isEmpty() || deviceId.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        for (int i = 0; i < m_peerDevices.size(); ++i) {
            QVariantMap d = m_peerDevices[i].toMap();
            if (d.value("deviceId").toString() == deviceId) {
                d.insert("trusted", true);
                m_peerDevices[i] = d;
            }
        }
        for (int i = 0; i < m_conversations.size(); ++i) {
            QVariantMap c = m_conversations[i].toMap();
            if (c.value("mailboxId").toString() == mb
                && c.value("conversationId").toString() == m_selectedConversationId) {
                c.insert("verified", true);
                m_conversations[i] = c;
            }
        }
        emit peerDevicesChanged();
        emit conversationsChanged();
        emit selectionChanged();
        setStatus(tr("Verified safety fingerprint for %1.").arg(peer), false);
        return;
    }

    QJsonObject cmd;
    cmd.insert("cmd", "verify_device");
    cmd.insert("peer", peer);
    cmd.insert("device_id", deviceId);
    if (!expectedFingerprint.trimmed().isEmpty())
        cmd.insert("expected_fingerprint", expectedFingerprint.trimmed());
    sendRequest(mb, cmd, [this, peer](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        setStatus(tr("Verified safety fingerprint for %1.").arg(peer), false);
        refreshPeerDevices();
        refresh();
    });
}

void Backend::grantMediaPermit(const QString &mailboxId, const QString &sender,
                               bool allowFile, bool allowVoice, bool onlineOnly) {
    if (sender.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        QVariantMap p;
        p.insert("sender", sender);
        p.insert("allowFile", allowFile);
        p.insert("allowVoice", allowVoice);
        p.insert("onlineOnly", onlineOnly);
        p.insert("granted", true);
        m_permitsGrantedByMe.insert(compositeKey(mb, sender), p);
        updateSelectedPeerPermit();
        setStatus(tr("Updated media permit for %1.").arg(sender), false);
        return;
    }

    QJsonObject cmd;
    cmd.insert("cmd", "grant_media_permit");
    cmd.insert("sender", sender);
    cmd.insert("allow_file", allowFile);
    cmd.insert("allow_voice", allowVoice);
    cmd.insert("online_only", onlineOnly);
    sendRequest(mb, cmd, [this, mb, sender](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        setStatus(tr("Updated media permit for %1.").arg(sender), false);
        fetchPermitsForMailbox(mb);
    });
}

void Backend::revokeMediaPermit(const QString &mailboxId, const QString &sender) {
    if (sender.isEmpty())
        return;
    const QString mb = effectiveMailboxId(mailboxId);
    if (m_demoMode) {
        m_permitsGrantedByMe.remove(compositeKey(mb, sender));
        updateSelectedPeerPermit();
        setStatus(tr("Revoked media permit for %1.").arg(sender), false);
        return;
    }

    QJsonObject cmd;
    cmd.insert("cmd", "revoke_media_permit");
    cmd.insert("sender", sender);
    sendRequest(mb, cmd, [this, mb, sender](bool ok, const QJsonObject &, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        m_permitsGrantedByMe.remove(compositeKey(mb, sender));
        updateSelectedPeerPermit();
        setStatus(tr("Revoked media permit for %1.").arg(sender), false);
    });
}

void Backend::eraseSelectedConversation() {
    if (m_selectedConversationId.isEmpty())
        return;
    const QString mb = m_selectedMailboxId;
    const QString cid = m_selectedConversationId;
    if (m_demoMode) {
        m_messages.clear();
        m_demoMessages.remove(compositeKey(mb, cid));
        for (int i = 0; i < m_conversations.size(); ++i) {
            QVariantMap c = m_conversations[i].toMap();
            if (c.value("mailboxId").toString() == mb && c.value("conversationId").toString() == cid) {
                c.insert("lastMessagePreview", QString());
                c.insert("unreadCount", 0);
                m_conversations[i] = c;
                break;
            }
        }
        emit messagesChanged();
        emit conversationsChanged();
        setStatus(tr("Erased local chat history on this device."), false);
        return;
    }

    QJsonObject cmd;
    cmd.insert("cmd", "erase_conversation");
    cmd.insert("conversation_id", cid);
    sendRequest(mb, cmd, [this](bool ok, const QJsonObject &data, const QString &err) {
        if (!ok) {
            setStatus(err, true);
            return;
        }
        const int deleted = data.value("messages_deleted").toInt(0);
        setStatus(tr("Erased %Ln local messages on this device.", "", deleted), false);
        m_messages.clear();
        emit messagesChanged();
        refresh();
    });
}

void Backend::copyToClipboard(const QString &text) {
    if (text.isEmpty())
        return;
    if (QClipboard *clip = QGuiApplication::clipboard())
        clip->setText(text);
    setStatus(tr("Copied to clipboard."), false);
}

void Backend::clearStatus() {
    if (m_statusMessage.isEmpty())
        return;
    m_statusMessage.clear();
    m_statusIsError = false;
    emit statusChanged();
}

void Backend::dismissAlert() {
    if (m_activeAlert.isEmpty())
        return;
    m_activeAlert.clear();
    emit alertChanged();
}

QString Backend::qrUrl(const QString &payload) const {
    if (payload.isEmpty())
        return {};
    return QStringLiteral("image://qr/") + QString::fromLatin1(QUrl::toPercentEncoding(payload));
}

QString Backend::formatFingerprint(const QString &hex) const {
    const QString clean = hex.trimmed().toUpper();
    QStringList groups;
    for (int i = 0; i < clean.size(); i += 4)
        groups << clean.mid(i, 4);
    return groups.join(' ');
}

void Backend::attemptConnect() {
    if (m_socket.state() != QLocalSocket::UnconnectedState)
        return;
    m_socket.connectToServer(m_socketPath, QIODevice::ReadWrite);
}

void Backend::onSocketConnected() {
    m_daemonConnected = true;
    m_reconnectDelayMs = 400;
    m_readBuffer.clear();
    emit stateChanged();

    sendRequest({}, QJsonObject{{"cmd", "subscribe"}}, [this](bool ok, const QJsonObject &, const QString &err) {
        if (!ok)
            setStatus(err, true);
    });
    refresh();
}

void Backend::onSocketDisconnected() {
    m_daemonConnected = false;
    m_connectionState = "disconnected";
    if (m_sending) {
        m_sending = false;
        emit sendingChanged();
    }
    m_pending.clear();
    emit stateChanged();
    m_reconnectTimer.start(m_reconnectDelayMs);
    m_reconnectDelayMs = qMin(m_reconnectDelayMs * 2, kMaxReconnectDelayMs);
}

void Backend::onSocketError(QLocalSocket::LocalSocketError) {
    if (!m_daemonConnected) {
        m_connectionState = "disconnected";
        emit stateChanged();
        m_reconnectTimer.start(m_reconnectDelayMs);
        m_reconnectDelayMs = qMin(m_reconnectDelayMs * 2, kMaxReconnectDelayMs);
    }
}

void Backend::onSocketReadyRead() {
    m_readBuffer.append(m_socket.readAll());
    if (m_readBuffer.size() > kMaxIpcLineBytes * 4) {
        // Protect against runaway framing errors on the local socket.
        m_socket.abort();
        return;
    }
    int newline = -1;
    while ((newline = m_readBuffer.indexOf('\n')) >= 0) {
        const QByteArray line = m_readBuffer.left(newline).trimmed();
        m_readBuffer.remove(0, newline + 1);
        if (!line.isEmpty())
            handleIncomingLine(line);
    }
}

void Backend::sendRequest(const QString &mailboxId, const QJsonObject &command, ResponseHandler handler) {
    if (m_socket.state() != QLocalSocket::ConnectedState) {
        if (handler)
            handler(false, {}, tr("Not connected to ocd daemon."));
        return;
    }
    const quint64 id = m_nextRequestId++;
    QJsonObject req = command;
    req.insert("id", static_cast<qint64>(id));
    if (!mailboxId.isEmpty())
        req.insert("mailbox_id", mailboxId);
    if (handler)
        m_pending.insert(id, std::move(handler));

    QByteArray line = QJsonDocument(req).toJson(QJsonDocument::Compact);
    line.append('\n');
    m_socket.write(line);
    m_socket.flush();
}

void Backend::handleIncomingLine(const QByteArray &line) {
    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject())
        return;
    const QJsonObject obj = doc.object();

    if (obj.contains("event")) {
        handleIpcEvent(obj);
        return;
    }

    const quint64 id = static_cast<quint64>(obj.value("id").toDouble(0));
    if (auto it = m_pending.find(id); it != m_pending.end()) {
        ResponseHandler handler = std::move(it.value());
        m_pending.erase(it);
        const bool ok = obj.value("ok").toBool(false);
        const QJsonObject data = obj.value("data").toObject();
        const QString err = obj.value("error").toString();
        handler(ok, data, err);
    }
}

void Backend::handleIpcEvent(const QJsonObject &obj) {
    const QString ev = obj.value("event").toString();

    if (ev == "message_received") {
        const QString mb = obj.value("mailbox_id").toString();
        const QString cid = obj.value("conversation_id").toString();
        const QVariantMap msg = parseMessage(obj.value("message").toObject());

        const bool isOpen = (!m_selectedConversationId.isEmpty()
                             && m_selectedConversationId == cid
                             && (mb.isEmpty() || mb == m_selectedMailboxId));

        if (isOpen) {
            upsertOpenMessage(msg);

            if (!msg.value("outgoing").toBool()) {
                QJsonObject markCmd;
                markCmd.insert("cmd", "mark_read");
                markCmd.insert("conversation_id", cid);
                sendRequest(m_selectedMailboxId, markCmd);
            }
        }

        bool foundConv = false;
        for (int i = 0; i < m_conversations.size(); ++i) {
            QVariantMap c = m_conversations[i].toMap();
            if (c.value("conversationId").toString() == cid
                && (mb.isEmpty() || c.value("mailboxId").toString() == mb)) {
                foundConv = true;
                break;
            }
        }
        if (foundConv) {
            updateConversationPreview(mb, cid, msg.value("body").toString(),
                                      msg.value("timestampMs").toLongLong(),
                                      !isOpen && !msg.value("outgoing").toBool());
        } else {
            refresh();
        }
        return;
    }

    if (ev == "message_status") {
        const QString mid = obj.value("id").toString();
        const QString status = obj.value("status").toString();
        for (int i = 0; i < m_messages.size(); ++i) {
            QVariantMap m = m_messages[i].toMap();
            if (m.value("id").toString() == mid) {
                m.insert("status", status);
                m_messages[i] = m;
                emit messagesChanged();
                break;
            }
        }
        return;
    }

    if (ev == "contact_updated") {
        upsertConversation(parseConversation(obj.value("conversation").toObject()));
        return;
    }

    if (ev == "device_alert") {
        QVariantMap alert;
        alert.insert("peer", obj.value("peer").toString());
        alert.insert("reason", obj.value("reason").toString());
        alert.insert("deviceId", obj.value("device_id").toString());
        alert.insert("fingerprint", obj.value("fingerprint").toString());
        m_activeAlert = alert;
        emit alertChanged();
        refreshPeerDevices();
        return;
    }

    if (ev == "connection_changed") {
        const QString mb = obj.value("mailbox_id").toString();
        const QString state = obj.value("state").toString("offline");
        for (int i = 0; i < m_mailboxes.size(); ++i) {
            QVariantMap m = m_mailboxes[i].toMap();
            if (mb.isEmpty() || m.value("mailboxId").toString() == mb) {
                m.insert("connection", state);
                m_mailboxes[i] = m;
            }
        }
        recomputeAggregates();
        emit stateChanged();
        return;
    }

    if (ev == "conversation_erased") {
        const QString mb = obj.value("mailbox_id").toString();
        const QString cid = obj.value("conversation_id").toString();
        if (m_selectedConversationId == cid && (mb.isEmpty() || mb == m_selectedMailboxId)) {
            m_messages.clear();
            emit messagesChanged();
        }
        for (int i = 0; i < m_conversations.size(); ++i) {
            QVariantMap c = m_conversations[i].toMap();
            if (c.value("conversationId").toString() == cid
                && (mb.isEmpty() || c.value("mailboxId").toString() == mb)) {
                c.insert("lastMessagePreview", QString());
                c.insert("unreadCount", 0);
                m_conversations[i] = c;
            }
        }
        recomputeAggregates();
        emit conversationsChanged();
        emit stateChanged();
        return;
    }

    if (ev == "all_history_erased") {
        const QString mb = obj.value("mailbox_id").toString();
        if (mb.isEmpty() || mb == m_selectedMailboxId) {
            m_messages.clear();
            emit messagesChanged();
        }
        refresh();
    }
}

void Backend::recomputeAggregates() {
    int unread = 0;
    for (const QVariant &v : m_conversations)
        unread += v.toMap().value("unreadCount").toInt();
    m_totalUnread = unread;

    if (!m_daemonConnected && !m_demoMode) {
        m_connectionState = "disconnected";
        return;
    }
    if (m_mailboxes.isEmpty()) {
        m_connectionState = m_daemonConnected ? "connected" : "disconnected";
        return;
    }
    bool anyConnected = false;
    bool anyReconnecting = false;
    for (const QVariant &v : m_mailboxes) {
        const QString s = v.toMap().value("connection").toString();
        if (s == "connected")
            anyConnected = true;
        else if (s == "reconnecting")
            anyReconnecting = true;
    }
    if (anyConnected)
        m_connectionState = "connected";
    else if (anyReconnecting)
        m_connectionState = "reconnecting";
    else
        m_connectionState = "offline";
}

void Backend::sortConversations() {
    std::stable_sort(m_conversations.begin(), m_conversations.end(), [](const QVariant &a, const QVariant &b) {
        const QVariantMap ma = a.toMap();
        const QVariantMap mb = b.toMap();
        const qlonglong ta = ma.value("lastEventAtMs").toLongLong();
        const qlonglong tb = mb.value("lastEventAtMs").toLongLong();
        if (ta != tb)
            return ta > tb;
        return ma.value("title").toString().compare(mb.value("title").toString(), Qt::CaseInsensitive) < 0;
    });
}

void Backend::upsertConversation(const QVariantMap &conv) {
    const QString mb = conv.value("mailboxId").toString();
    const QString cid = conv.value("conversationId").toString();
    bool replaced = false;
    for (int i = 0; i < m_conversations.size(); ++i) {
        const QVariantMap existing = m_conversations[i].toMap();
        if (existing.value("mailboxId").toString() == mb && existing.value("conversationId").toString() == cid) {
            m_conversations[i] = conv;
            replaced = true;
            break;
        }
    }
    if (!replaced)
        m_conversations.append(conv);
    sortConversations();
    recomputeAggregates();
    emit conversationsChanged();
    emit stateChanged();
    if (mb == m_selectedMailboxId && cid == m_selectedConversationId)
        emit selectionChanged();
}

void Backend::fetchPermitsForMailbox(const QString &mailboxId) {
    if (mailboxId.isEmpty() || m_demoMode)
        return;
    sendRequest(mailboxId, QJsonObject{{"cmd", "list_media_permits"}},
                [this, mailboxId](bool ok, const QJsonObject &data, const QString &) {
                    if (!ok)
                        return;
                    // Remove stale entries for this mailbox before repopulating.
                    const QString prefix = mailboxId + '\n';
                    for (auto it = m_permitsGrantedByMe.begin(); it != m_permitsGrantedByMe.end();) {
                        if (it.key().startsWith(prefix))
                            it = m_permitsGrantedByMe.erase(it);
                        else
                            ++it;
                    }
                    for (const QJsonValue &v : data.value("granted_by_me").toArray()) {
                        const QJsonObject obj = v.toObject();
                        const QString sender = obj.value("sender").toString();
                        QVariantMap p;
                        p.insert("sender", sender);
                        p.insert("allowFile", obj.value("allow_file").toBool(false));
                        p.insert("allowVoice", obj.value("allow_voice").toBool(false));
                        p.insert("onlineOnly", obj.value("online_only").toBool(false));
                        p.insert("granted", true);
                        m_permitsGrantedByMe.insert(compositeKey(mailboxId, sender), p);
                    }
                    updateSelectedPeerPermit();
                });
}

void Backend::updateSelectedPeerPermit() {
    const QString peer = selectedDmPeer();
    if (peer.isEmpty()) {
        m_selectedPeerPermit.clear();
        emit permitChanged();
        return;
    }
    const QString key = compositeKey(m_selectedMailboxId, peer);
    if (m_permitsGrantedByMe.contains(key)) {
        m_selectedPeerPermit = m_permitsGrantedByMe.value(key);
    } else {
        m_selectedPeerPermit = QVariantMap{
            {"sender", peer},
            {"allowFile", false},
            {"allowVoice", false},
            {"onlineOnly", false},
            {"granted", false},
        };
    }
    emit permitChanged();
}

void Backend::upsertOpenMessage(const QVariantMap &msg) {
    const QString mid = msg.value("id").toString();
    for (int i = 0; i < m_messages.size(); ++i) {
        if (m_messages[i].toMap().value("id").toString() == mid) {
            QVariantMap merged = msg;
            // Preserve a more-progressed delivery status if MessageStatus arrived before Queued reply.
            const QString existingStatus = m_messages[i].toMap().value("status").toString();
            const QString incomingStatus = msg.value("status").toString();
            if (incomingStatus == "queued"
                && (existingStatus == "sent" || existingStatus == "delivered"
                    || existingStatus == "expired" || existingStatus == "rejected"
                    || existingStatus == "cancelled")) {
                merged.insert("status", existingStatus);
            }
            m_messages[i] = merged;
            emit messagesChanged();
            return;
        }
    }
    m_messages.append(msg);
    emit messagesChanged();
}

void Backend::updateConversationPreview(const QString &mailboxId, const QString &conversationId,
                                        const QString &preview, qlonglong timestampMs,
                                        bool incrementUnread) {
    for (int i = 0; i < m_conversations.size(); ++i) {
        QVariantMap c = m_conversations[i].toMap();
        if (c.value("conversationId").toString() == conversationId
            && (mailboxId.isEmpty() || c.value("mailboxId").toString() == mailboxId)) {
            c.insert("lastMessagePreview", preview);
            c.insert("lastEventAtMs", timestampMs);
            if (incrementUnread)
                c.insert("unreadCount", c.value("unreadCount").toInt() + 1);
            m_conversations[i] = c;
            sortConversations();
            recomputeAggregates();
            emit conversationsChanged();
            emit stateChanged();
            break;
        }
    }
}

void Backend::setStatus(const QString &message, bool isError) {
    m_statusMessage = message;
    m_statusIsError = isError;
    emit statusChanged();
}

QString Backend::effectiveMailboxId(const QString &requested) const {
    if (!requested.isEmpty())
        return requested;
    if (!m_selectedMailboxId.isEmpty())
        return m_selectedMailboxId;
    if (!m_activeMailboxId.isEmpty())
        return m_activeMailboxId;
    if (!m_mailboxes.isEmpty())
        return m_mailboxes.constFirst().toMap().value("mailboxId").toString();
    return {};
}

QString Backend::selectedDmPeer() const {
    const QVariantMap c = selectedConversation();
    if (c.isEmpty() || c.value("kind").toString() != "dm")
        return {};
    return c.value("title").toString();
}

void Backend::loadDemoData() {
    m_daemonConnected = true;
    m_connectionState = "connected";
    m_activeMailboxId = "primary";

    m_mailboxes = {
        QVariantMap{
            {"mailboxId", "primary"},
            {"profile", "alex"},
            {"deviceId", "0196a8d0-0000-7000-8000-000000000001"},
            {"mailboxUrl", "https://chat.example.org"},
            {"connection", "connected"},
            {"totalUnread", 2},
            {"certDaysRemaining", 87},
        },
        QVariantMap{
            {"mailboxId", "work"},
            {"profile", "alex"},
            {"deviceId", "0196a8d0-0000-7000-8000-000000000002"},
            {"mailboxUrl", "https://mail.team.example"},
            {"connection", "connected"},
            {"totalUnread", 0},
            {"certDaysRemaining", 64},
        },
    };

    const qlonglong now = QDateTime::currentMSecsSinceEpoch();
    m_conversations = {
        QVariantMap{
            {"mailboxId", "primary"},
            {"conversationId", "demo-dm-maya"},
            {"kind", "dm"},
            {"title", "maya"},
            {"members", QStringList{"alex", "maya"}},
            {"email", "maya@example.org"},
            {"active", true},
            {"verified", true},
            {"unreadCount", 0},
            {"lastMessagePreview", "Verified safety numbers — ready for the hike!"},
            {"lastEventAtMs", now - 120000},
        },
        QVariantMap{
            {"mailboxId", "primary"},
            {"conversationId", "demo-group-family"},
            {"kind", "group"},
            {"title", "Sunday Dinner"},
            {"members", QStringList{"alex", "maya", "sam", "priya"}},
            {"email", ""},
            {"active", true},
            {"verified", true},
            {"unreadCount", 2},
            {"lastMessagePreview", "sam: Bringing sourdough and mango lassi"},
            {"lastEventAtMs", now - 360000},
        },
        QVariantMap{
            {"mailboxId", "work"},
            {"conversationId", "demo-dm-devon"},
            {"kind", "dm"},
            {"title", "devon"},
            {"members", QStringList{"alex", "devon"}},
            {"email", "devon@team.example"},
            {"active", true},
            {"verified", false},
            {"unreadCount", 0},
            {"lastMessagePreview", "Release checklist looks clean on ARM64."},
            {"lastEventAtMs", now - 900000},
        },
    };

    m_demoMessages.insert(compositeKey("primary", "demo-dm-maya"), {
        QVariantMap{
            {"seq", 1}, {"id", "m1"}, {"conversationId", "demo-dm-maya"},
            {"sender", "maya"}, {"outgoing", false}, {"kind", "text"},
            {"body", "Hey! Just installed OC on my laptop and paired over HTTPS."},
            {"status", "delivered"}, {"timestampMs", now - 600000},
        },
        QVariantMap{
            {"seq", 2}, {"id", "m2"}, {"conversationId", "demo-dm-maya"},
            {"sender", "alex"}, {"outgoing", true}, {"kind", "text"},
            {"body", "Nice — Hybrid PQC Double Ratchet is active. Sent you a trail map."},
            {"status", "delivered"}, {"timestampMs", now - 480000},
        },
        QVariantMap{
            {"seq", 3}, {"id", "m3"}, {"conversationId", "demo-dm-maya"},
            {"sender", "maya"}, {"outgoing", false}, {"kind", "file"},
            {"body", "trail-map-original.jpg (2.4 MiB)"},
            {"status", "delivered"}, {"timestampMs", now - 300000},
        },
        QVariantMap{
            {"seq", 4}, {"id", "m4"}, {"conversationId", "demo-dm-maya"},
            {"sender", "maya"}, {"outgoing", false}, {"kind", "voice"},
            {"body", "voice-note.opus (0:14)"},
            {"status", "delivered"}, {"timestampMs", now - 210000},
        },
        QVariantMap{
            {"seq", 5}, {"id", "m5"}, {"conversationId", "demo-dm-maya"},
            {"sender", "alex"}, {"outgoing", true}, {"kind", "text"},
            {"body", "Verified safety numbers — ready for the hike!"},
            {"status", "delivered"}, {"timestampMs", now - 120000},
        },
    });

    m_demoMessages.insert(compositeKey("primary", "demo-group-family"), {
        QVariantMap{
            {"seq", 1}, {"id", "g1"}, {"conversationId", "demo-group-family"},
            {"sender", "priya"}, {"outgoing", false}, {"kind", "text"},
            {"body", "Dinner at 6:30 PM works for everyone?"},
            {"status", "delivered"}, {"timestampMs", now - 720000},
        },
        QVariantMap{
            {"seq", 2}, {"id", "g2"}, {"conversationId", "demo-group-family"},
            {"sender", "sam"}, {"outgoing", false}, {"kind", "text"},
            {"body", "Bringing sourdough and mango lassi"},
            {"status", "delivered"}, {"timestampMs", now - 360000},
        },
    });

    m_demoMessages.insert(compositeKey("work", "demo-dm-devon"), {
        QVariantMap{
            {"seq", 1}, {"id", "w1"}, {"conversationId", "demo-dm-devon"},
            {"sender", "devon"}, {"outgoing", false}, {"kind", "text"},
            {"body", "Release checklist looks clean on ARM64."},
            {"status", "delivered"}, {"timestampMs", now - 900000},
        },
    });

    m_permitsGrantedByMe.insert(compositeKey("primary", "maya"), QVariantMap{
        {"sender", "maya"}, {"allowFile", true}, {"allowVoice", true},
        {"onlineOnly", false}, {"granted", true},
    });

    selectConversation("primary", "demo-dm-maya");
}
