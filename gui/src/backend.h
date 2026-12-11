#pragma once

#include <QHash>
#include <QJsonObject>
#include <QLocalSocket>
#include <QObject>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <functional>

class FilePicker;

// Event-driven IPC client for `ocd` over `$XDG_RUNTIME_DIR/oc/daemon.sock`
// (NDJSON). Never touches keys or crypto directly — all encryption, ratcheting,
// permits, and local storage remain owned by `ocd`.
class Backend : public QObject {
    Q_OBJECT

    Q_PROPERTY(bool daemonConnected READ daemonConnected NOTIFY stateChanged)
    Q_PROPERTY(bool demoMode READ demoMode CONSTANT)
    Q_PROPERTY(QString connectionState READ connectionState NOTIFY stateChanged)
    Q_PROPERTY(int totalUnread READ totalUnread NOTIFY stateChanged)
    Q_PROPERTY(QVariantList mailboxes READ mailboxes NOTIFY stateChanged)
    Q_PROPERTY(QString activeMailboxId READ activeMailboxId NOTIFY stateChanged)
    Q_PROPERTY(QVariantList conversations READ filteredConversations NOTIFY conversationsChanged)
    Q_PROPERTY(int allConversationCount READ allConversationCount NOTIFY conversationsChanged)
    Q_PROPERTY(QString searchQuery READ searchQuery WRITE setSearchQuery NOTIFY searchQueryChanged)
    Q_PROPERTY(QString mailboxFilter READ mailboxFilter WRITE setMailboxFilter NOTIFY mailboxFilterChanged)
    Q_PROPERTY(QString selectedMailboxId READ selectedMailboxId NOTIFY selectionChanged)
    Q_PROPERTY(QString selectedConversationId READ selectedConversationId NOTIFY selectionChanged)
    Q_PROPERTY(QVariantMap selectedConversation READ selectedConversation NOTIFY selectionChanged)
    Q_PROPERTY(bool hasSelection READ hasSelection NOTIFY selectionChanged)
    Q_PROPERTY(QVariantList messages READ messages NOTIFY messagesChanged)
    Q_PROPERTY(QVariantList peerDevices READ peerDevices NOTIFY peerDevicesChanged)
    Q_PROPERTY(int peerRosterSeq READ peerRosterSeq NOTIFY peerDevicesChanged)
    Q_PROPERTY(QVariantMap selectedPeerPermit READ selectedPeerPermit NOTIFY permitChanged)
    Q_PROPERTY(QVariantMap activeAlert READ activeAlert NOTIFY alertChanged)
    Q_PROPERTY(QString statusMessage READ statusMessage NOTIFY statusChanged)
    Q_PROPERTY(bool statusIsError READ statusIsError NOTIFY statusChanged)
    Q_PROPERTY(QString lastInviteToken READ lastInviteToken NOTIFY inviteChanged)
    Q_PROPERTY(qint64 lastInviteExpiresAt READ lastInviteExpiresAt NOTIFY inviteChanged)
    Q_PROPERTY(QString currentDraft READ currentDraft WRITE setCurrentDraft NOTIFY currentDraftChanged)
    Q_PROPERTY(bool sending READ sending NOTIFY sendingChanged)
    Q_PROPERTY(QString socketPath READ socketPath CONSTANT)

public:
    explicit Backend(const QString &socketPath = {}, FilePicker *filePicker = nullptr,
                     bool demoMode = false, QObject *parent = nullptr);
    ~Backend() override;

    static QString defaultSocketPath();

    bool daemonConnected() const { return m_daemonConnected; }
    bool demoMode() const { return m_demoMode; }
    QString connectionState() const { return m_connectionState; }
    int totalUnread() const { return m_totalUnread; }
    QVariantList mailboxes() const { return m_mailboxes; }
    QString activeMailboxId() const { return m_activeMailboxId; }
    QVariantList filteredConversations() const;
    int allConversationCount() const { return m_conversations.size(); }
    QString searchQuery() const { return m_searchQuery; }
    QString mailboxFilter() const { return m_mailboxFilter; }
    QString selectedMailboxId() const { return m_selectedMailboxId; }
    QString selectedConversationId() const { return m_selectedConversationId; }
    QVariantMap selectedConversation() const;
    bool hasSelection() const { return !m_selectedConversationId.isEmpty(); }
    QVariantList messages() const { return m_messages; }
    QVariantList peerDevices() const { return m_peerDevices; }
    int peerRosterSeq() const { return m_peerRosterSeq; }
    QVariantMap selectedPeerPermit() const { return m_selectedPeerPermit; }
    QVariantMap activeAlert() const { return m_activeAlert; }
    QString statusMessage() const { return m_statusMessage; }
    bool statusIsError() const { return m_statusIsError; }
    QString lastInviteToken() const { return m_lastInviteToken; }
    qint64 lastInviteExpiresAt() const { return m_lastInviteExpiresAt; }
    QString currentDraft() const;
    bool sending() const { return m_sending; }
    QString socketPath() const { return m_socketPath; }

    void setSearchQuery(const QString &query);
    void setMailboxFilter(const QString &mailboxId);
    void setCurrentDraft(const QString &draft);

    Q_INVOKABLE void reconnect();
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void selectConversation(const QString &mailboxId, const QString &conversationId);
    Q_INVOKABLE void selectConversationByIndex(int filteredIndex);
    Q_INVOKABLE void selectAdjacentConversation(int delta);
    Q_INVOKABLE void clearSelection();
    Q_INVOKABLE void sendText(const QString &text);
    Q_INVOKABLE void submitCurrentDraft();
    Q_INVOKABLE void pickAndSendFile();
    Q_INVOKABLE void pickAndSendVoice();
    Q_INVOKABLE void sendMediaFile(const QString &kind, const QString &path, const QString &caption = {});
    Q_INVOKABLE void sendMediaFileTo(const QString &mailboxId, const QString &conversationId,
                                     const QString &kind, const QString &path, const QString &caption = {});
    Q_INVOKABLE void downloadMedia(const QString &messageId);
    Q_INVOKABLE void issueInviteCode(const QString &mailboxId = {});
    Q_INVOKABLE void acceptInvite(const QString &mailboxId, const QString &token);
    Q_INVOKABLE void inviteEmail(const QString &mailboxId, const QString &email);
    Q_INVOKABLE void createGroup(const QString &mailboxId, const QString &name, const QString &membersCsv);
    Q_INVOKABLE void approveContact(const QString &mailboxId, const QString &peer);
    Q_INVOKABLE void refreshPeerDevices();
    Q_INVOKABLE void verifyDevice(const QString &mailboxId, const QString &peer,
                                  const QString &deviceId, const QString &expectedFingerprint);
    Q_INVOKABLE void grantMediaPermit(const QString &mailboxId, const QString &sender,
                                      bool allowFile, bool allowVoice, bool onlineOnly);
    Q_INVOKABLE void revokeMediaPermit(const QString &mailboxId, const QString &sender);
    Q_INVOKABLE void eraseSelectedConversation();
    Q_INVOKABLE void copyToClipboard(const QString &text);
    Q_INVOKABLE void clearStatus();
    Q_INVOKABLE void dismissAlert();
    Q_INVOKABLE QString qrUrl(const QString &payload) const;
    Q_INVOKABLE QString formatFingerprint(const QString &hex) const;

signals:
    void stateChanged();
    void conversationsChanged();
    void searchQueryChanged();
    void mailboxFilterChanged();
    void selectionChanged();
    void messagesChanged();
    void peerDevicesChanged();
    void permitChanged();
    void alertChanged();
    void statusChanged();
    void inviteChanged();
    void currentDraftChanged();
    void sendingChanged();

private slots:
    void onSocketConnected();
    void onSocketDisconnected();
    void onSocketReadyRead();
    void onSocketError(QLocalSocket::LocalSocketError error);
    void attemptConnect();

private:
    using ResponseHandler = std::function<void(bool ok, const QJsonObject &data, const QString &error)>;

    void sendRequest(const QString &mailboxId, const QJsonObject &command, ResponseHandler handler = {});
    void handleIncomingLine(const QByteArray &line);
    void handleIpcEvent(const QJsonObject &obj);
    void recomputeAggregates();
    void sortConversations();
    void upsertConversation(const QVariantMap &conv);
    void updateSelectedPeerPermit();
    void upsertOpenMessage(const QVariantMap &msg);
    void updateConversationPreview(const QString &mailboxId, const QString &conversationId,
                                   const QString &preview, qlonglong timestampMs,
                                   bool incrementUnread);
    void setStatus(const QString &message, bool isError);
    void loadDemoData();
    void fetchPermitsForMailbox(const QString &mailboxId);
    QString effectiveMailboxId(const QString &requested) const;
    QString selectedDmPeer() const;

    QString m_socketPath;
    FilePicker *m_filePicker = nullptr;
    bool m_demoMode = false;

    QLocalSocket m_socket;
    QTimer m_reconnectTimer;
    int m_reconnectDelayMs = 400;
    QByteArray m_readBuffer;
    quint64 m_nextRequestId = 1;
    QHash<quint64, ResponseHandler> m_pending;

    bool m_daemonConnected = false;
    QString m_connectionState = "disconnected";
    int m_totalUnread = 0;
    QVariantList m_mailboxes;
    QString m_activeMailboxId;

    QVariantList m_conversations;
    QString m_searchQuery;
    QString m_mailboxFilter;
    QString m_selectedMailboxId;
    QString m_selectedConversationId;

    QVariantList m_messages;
    QVariantList m_peerDevices;
    int m_peerRosterSeq = 0;
    // Permits keyed by "<mailbox_id>\n<sender>" granted by this user.
    QHash<QString, QVariantMap> m_permitsGrantedByMe;
    QVariantMap m_selectedPeerPermit;
    QVariantMap m_activeAlert;

    QString m_statusMessage;
    bool m_statusIsError = false;
    QString m_lastInviteToken;
    qint64 m_lastInviteExpiresAt = 0;

    // Per-conversation composer drafts keyed by "<mailbox_id>\n<conversation_id>".
    QHash<QString, QString> m_drafts;
    bool m_sending = false;

    // Demo-only per-conversation messages keyed by "<mailbox_id>\n<conversation_id>".
    QHash<QString, QVariantList> m_demoMessages;
};
