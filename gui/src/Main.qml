import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 980
    height: 680
    minimumWidth: 360
    minimumHeight: 460
    visible: true
    title: backend.totalUnread > 0 ? "OC (" + backend.totalUnread + ")" : "OC"
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    // Automatically adapts to single-pane touch navigation on narrow screens (e.g. Omarchy Phone).
    readonly property bool narrow: width < 680
    readonly property bool anyDialogOpen: inviteDialog.opened || groupDialog.opened
                                          || verifyDialog.opened || permitDialog.opened
                                          || eraseDialog.opened || helpPopup.opened
    readonly property bool typing: anyDialogOpen || searchField.activeFocus || composerField.activeFocus

    readonly property color railColor: theme.colors.lighter_background || (theme.light ? "#f3f4f7" : "#101216")
    readonly property color elevatedColor: theme.colors.selection || (theme.light ? "#e7ebf3" : "#1d212b")
    readonly property color incomingBubbleColor: theme.light ? Qt.darker(theme.background, 1.08) : Qt.lighter(theme.background, 1.32)
    readonly property color mutedText: theme.colors.dark_foreground || theme.colors.muted || (theme.light ? "#5a6270" : "#8f96a6")
    readonly property color borderColor: theme.light ? "#1f000000" : "#22ffffff"
    readonly property color okColor: theme.colors.green || (theme.light ? "#15803d" : "#3dd68c")
    readonly property color warnColor: theme.colors.yellow || (theme.light ? "#a16207" : "#eab308")
    readonly property color dangerColor: theme.colors.red || (theme.light ? "#dc2626" : "#f87171")

    function formatTime(ms) {
        if (!ms || ms <= 0)
            return ""
        // Read translator.language so formatted dates refresh on live language switch.
        void translator.language
        const d = new Date(ms)
        const now = new Date()
        if (d.toDateString() === now.toDateString())
            return d.toLocaleTimeString(Qt.locale(), Locale.ShortFormat)
        return d.toLocaleDateString(Qt.locale(), Locale.ShortFormat)
    }

    function statusGlyph(status) {
        if (status === "delivered")
            return "\u2713\u2713"
        if (status === "sent")
            return "\u2713"
        if (status === "queued")
            return "\u2026"
        if (status === "expired" || status === "rejected" || status === "cancelled")
            return "!"
        return ""
    }

    function connectionLabel(state) {
        if (state === "connected")
            return qsTr("Encrypted & Connected")
        if (state === "reconnecting")
            return qsTr("Reconnecting...")
        if (state === "offline")
            return qsTr("Offline (queued locally)")
        return qsTr("Daemon disconnected")
    }

    function connectionDotColor(state) {
        if (state === "connected")
            return win.okColor
        if (state === "reconnecting")
            return win.warnColor
        return win.dangerColor
    }

    function avatarInitials(title) {
        if (!title || title.length === 0)
            return "?"
        const parts = String(title).trim().split(/\s+/)
        if (parts.length >= 2)
            return String(parts[0].charAt(0) + parts[1].charAt(0)).toUpperCase()
        return String(title).slice(0, 2).toUpperCase()
    }

    // Editor-safe shortcuts (work everywhere, even while typing in the composer).
    Shortcut { sequence: "Ctrl+K"; onActivated: { if (win.narrow) backend.clearSelection(); searchField.forceActiveFocus(); searchField.selectAll() } }
    Shortcut { sequence: "Ctrl+N"; onActivated: inviteDialog.open() }
    Shortcut { sequence: "Ctrl+G"; onActivated: groupDialog.open() }
    Shortcut { sequence: "Ctrl+I"; enabled: backend.hasSelection && backend.selectedConversation.kind === "dm"; onActivated: verifyDialog.open() }
    Shortcut { sequence: "Ctrl+M"; enabled: backend.hasSelection && backend.selectedConversation.kind === "dm"; onActivated: permitDialog.open() }
    Shortcut { sequence: "Ctrl+O"; enabled: backend.hasSelection; onActivated: backend.pickAndSendFile() }
    Shortcut { sequence: "Ctrl+Up"; onActivated: backend.selectAdjacentConversation(-1) }
    Shortcut { sequence: "Ctrl+Down"; onActivated: backend.selectAdjacentConversation(1) }
    Shortcut { sequence: "F1"; onActivated: helpPopup.opened ? helpPopup.close() : helpPopup.open() }
    Shortcut { sequence: "Ctrl+Q"; onActivated: Qt.quit() }
    Shortcut {
        sequence: "Escape"
        enabled: !win.anyDialogOpen
        onActivated: {
            if (searchField.activeFocus && searchField.text !== "") {
                searchField.text = ""
                backend.searchQuery = ""
            } else if (win.narrow && backend.hasSelection) {
                backend.clearSelection()
            } else {
                backend.clearStatus()
            }
        }
    }

    // Single-key shortcuts are disabled while any text field or dialog has focus.
    Shortcut { sequence: "?"; enabled: !win.typing; onActivated: helpPopup.opened ? helpPopup.close() : helpPopup.open() }
    Shortcut { sequence: "Q"; enabled: !win.typing; onActivated: Qt.quit() }
    Shortcut { sequence: "Up"; enabled: !win.typing; onActivated: backend.selectAdjacentConversation(-1) }
    Shortcut { sequence: "Down"; enabled: !win.typing; onActivated: backend.selectAdjacentConversation(1) }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            spacing: 0

            // Optional security alert banner (new or changed peer device key).
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: visible ? alertRow.implicitHeight + 16 : 0
                visible: !!backend.activeAlert.peer
                color: theme.light ? "#fef3c7" : "#3b2e0a"

                RowLayout {
                    id: alertRow
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 12

                    Label {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: qsTr("Device alert for %1: %2").arg(backend.activeAlert.peer || "").arg(backend.activeAlert.reason || "")
                        color: win.warnColor
                        font.bold: true
                        wrapMode: Text.Wrap
                    }

                    Button {
                        text: qsTr("Verify")
                        flat: true
                        Material.roundedScale: theme.radius
                        onClicked: verifyDialog.open()
                    }

                    Button {
                        text: qsTr("Dismiss")
                        flat: true
                        Material.roundedScale: theme.radius
                        onClicked: backend.dismissAlert()
                    }
                }
            }

            // Main content: two-pane on desktop, single-pane stack on narrow phone width.
            RowLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0

                // ── Left Sidebar: Mailboxes, Search & Conversations ──
                Rectangle {
                    id: sidebar
                    objectName: "sidebar"
                    visible: !win.narrow || !backend.hasSelection
                    Layout.preferredWidth: win.narrow ? win.width : 300
                    Layout.fillWidth: win.narrow
                    Layout.fillHeight: true
                    color: win.railColor

                    ColumnLayout {
                        anchors.fill: parent
                        spacing: 0

                        // Top header bar with connection status & quick actions.
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.margins: 12
                            spacing: 8

                            Rectangle {
                                Layout.preferredWidth: 9
                                Layout.preferredHeight: 9
                                radius: 5
                                color: win.connectionDotColor(backend.connectionState)
                            }

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 1

                                Label {
                                    Layout.fillWidth: true
                                    text: "OC"
                                    font.pixelSize: 16
                                    font.bold: true
                                    elide: Text.ElideRight
                                }

                                Label {
                                    objectName: "connectionLabel"
                                    Layout.fillWidth: true
                                    text: win.connectionLabel(backend.connectionState)
                                    font.pixelSize: 11
                                    color: win.mutedText
                                    elide: Text.ElideRight
                                }
                            }

                            ToolButton {
                                objectName: "inviteButton"
                                implicitWidth: 34
                                implicitHeight: 34
                                text: "+"
                                font.pixelSize: 18
                                font.bold: true
                                ToolTip.visible: hovered
                                ToolTip.text: qsTr("Invite or accept code (Ctrl+N)")
                                onClicked: inviteDialog.open()
                            }

                            ToolButton {
                                objectName: "groupButton"
                                implicitWidth: 34
                                implicitHeight: 34
                                text: "#"
                                font.pixelSize: 16
                                font.bold: true
                                ToolTip.visible: hovered
                                ToolTip.text: qsTr("New encrypted group (Ctrl+G)")
                                onClicked: groupDialog.open()
                            }

                            ToolButton {
                                objectName: "helpButton"
                                implicitWidth: 34
                                implicitHeight: 34
                                text: "?"
                                font.pixelSize: 15
                                ToolTip.visible: hovered
                                ToolTip.text: qsTr("Keyboard shortcuts (F1)")
                                onClicked: helpPopup.open()
                            }
                        }

                        // Mailbox filter pills when connected to more than one mailbox.
                        Flow {
                            Layout.fillWidth: true
                            Layout.leftMargin: 12
                            Layout.rightMargin: 12
                            Layout.bottomMargin: 8
                            spacing: 6
                            visible: backend.mailboxes.length > 1

                            Button {
                                id: allMailboxesBtn
                                text: qsTr("All")
                                highlighted: backend.mailboxFilter === ""
                                flat: backend.mailboxFilter !== ""
                                implicitHeight: 28
                                Material.roundedScale: theme.radius
                                onClicked: backend.mailboxFilter = ""
                                contentItem: Label {
                                    text: allMailboxesBtn.text
                                    font.pixelSize: 12
                                    color: allMailboxesBtn.highlighted ? theme.accentForeground : theme.foreground
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }

                            Repeater {
                                model: backend.mailboxes
                                delegate: Button {
                                    id: mbFilterBtn
                                    required property var modelData
                                    text: modelData.mailboxId
                                    highlighted: backend.mailboxFilter === modelData.mailboxId
                                    flat: backend.mailboxFilter !== modelData.mailboxId
                                    implicitHeight: 28
                                    Material.roundedScale: theme.radius
                                    onClicked: backend.mailboxFilter = modelData.mailboxId
                                    contentItem: Label {
                                        textFormat: Text.PlainText
                                        text: mbFilterBtn.text
                                        font.pixelSize: 12
                                        color: mbFilterBtn.highlighted ? theme.accentForeground : theme.foreground
                                        horizontalAlignment: Text.AlignHCenter
                                        verticalAlignment: Text.AlignVCenter
                                    }
                                }
                            }
                        }

                        // Search / instant filter input.
                        TextField {
                            id: searchField
                            objectName: "searchField"
                            Layout.fillWidth: true
                            Layout.leftMargin: 12
                            Layout.rightMargin: 12
                            Layout.bottomMargin: 8
                            placeholderText: qsTr("Search contacts and chats...")
                            text: backend.searchQuery
                            onTextChanged: backend.searchQuery = text
                            onAccepted: {
                                if (backend.conversations.length > 0)
                                    backend.selectConversationByIndex(0)
                                composerField.forceActiveFocus()
                            }
                        }

                        // Divider
                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: win.borderColor
                        }

                        // Conversation list.
                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            ListView {
                                id: conversationList
                                objectName: "conversationList"
                                anchors.fill: parent
                                anchors.margins: 6
                                clip: true
                                spacing: 2
                                model: backend.conversations

                                delegate: Rectangle {
                                    required property var modelData
                                    required property int index
                                    readonly property bool selected:
                                        modelData.mailboxId === backend.selectedMailboxId
                                        && modelData.conversationId === backend.selectedConversationId

                                    width: ListView.view.width
                                    height: 64
                                    radius: Math.min(6, theme.radius)
                                    color: selected ? win.elevatedColor : (rowMouse.containsMouse ? Qt.alpha(win.elevatedColor, 0.5) : "transparent")

                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.leftMargin: 10
                                        anchors.rightMargin: 10
                                        spacing: 10

                                        // Avatar circle
                                        Rectangle {
                                            Layout.preferredWidth: 38
                                            Layout.preferredHeight: 38
                                            radius: 19
                                            color: modelData.kind === "group"
                                                   ? Qt.alpha(theme.accent, 0.22)
                                                   : (selected ? theme.accent : Qt.alpha(theme.foreground, 0.12))

                                            Label {
                                                anchors.centerIn: parent
                                                textFormat: Text.PlainText
                                                text: modelData.kind === "group" ? "#" : win.avatarInitials(modelData.title)
                                                font.pixelSize: 13
                                                font.bold: true
                                                color: selected && modelData.kind !== "group" ? theme.accentForeground : theme.foreground
                                            }
                                        }

                                        // Title + preview
                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            spacing: 3

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 6

                                                Label {
                                                    Layout.fillWidth: true
                                                    textFormat: Text.PlainText
                                                    text: modelData.title
                                                    font.pixelSize: 14
                                                    font.bold: modelData.unreadCount > 0 || selected
                                                    elide: Text.ElideRight
                                                }

                                                // Mailbox tag when multiple mailboxes are configured.
                                                Rectangle {
                                                    visible: backend.mailboxes.length > 1
                                                    Layout.preferredWidth: mbLabel.implicitWidth + 10
                                                    Layout.preferredHeight: 18
                                                    radius: Math.min(4, theme.radius)
                                                    color: Qt.alpha(theme.foreground, 0.1)

                                                    Label {
                                                        id: mbLabel
                                                        anchors.centerIn: parent
                                                        textFormat: Text.PlainText
                                                        text: modelData.mailboxId
                                                        font.pixelSize: 10
                                                        color: win.mutedText
                                                    }
                                                }

                                                Label {
                                                    textFormat: Text.PlainText
                                                    text: win.formatTime(modelData.lastEventAtMs)
                                                    font.pixelSize: 11
                                                    color: win.mutedText
                                                }
                                            }

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 6

                                                Label {
                                                    Layout.fillWidth: true
                                                    textFormat: Text.PlainText
                                                    text: modelData.lastMessagePreview || (modelData.active ? qsTr("No messages yet") : qsTr("Inactive contact"))
                                                    font.pixelSize: 12
                                                    color: win.mutedText
                                                    elide: Text.ElideRight
                                                }

                                                // Verified indicator dot
                                                Rectangle {
                                                    visible: modelData.verified && modelData.unreadCount === 0
                                                    Layout.preferredWidth: 7
                                                    Layout.preferredHeight: 7
                                                    radius: 4
                                                    color: win.okColor
                                                }

                                                // Unread pill
                                                Rectangle {
                                                    visible: modelData.unreadCount > 0
                                                    Layout.preferredWidth: Math.max(20, unreadText.implicitWidth + 10)
                                                    Layout.preferredHeight: 20
                                                    radius: 10
                                                    color: theme.accent

                                                    Label {
                                                        id: unreadText
                                                        anchors.centerIn: parent
                                                        text: String(modelData.unreadCount)
                                                        font.pixelSize: 11
                                                        font.bold: true
                                                        color: theme.accentForeground
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    MouseArea {
                                        id: rowMouse
                                        anchors.fill: parent
                                        hoverEnabled: true
                                        onClicked: backend.selectConversation(modelData.mailboxId, modelData.conversationId)
                                    }
                                }
                            }

                            // Empty list / daemon disconnected message.
                            ColumnLayout {
                                anchors.centerIn: parent
                                width: parent.width - 32
                                spacing: 10
                                visible: backend.conversations.length === 0

                                Label {
                                    Layout.fillWidth: true
                                    horizontalAlignment: Text.AlignHCenter
                                    wrapMode: Text.Wrap
                                    color: win.mutedText
                                    text: !backend.daemonConnected
                                          ? qsTr("Start ocd to connect to your encrypted mailbox.")
                                          : (backend.allConversationCount === 0
                                             ? qsTr("No conversations yet. Press Ctrl+N to invite someone.")
                                             : qsTr("No matching conversations."))
                                }

                                Button {
                                    Layout.alignment: Qt.AlignHCenter
                                    visible: !backend.daemonConnected
                                    text: qsTr("Reconnect")
                                    Material.roundedScale: theme.radius
                                    onClicked: backend.reconnect()
                                }
                            }
                        }
                    }
                }

                // Vertical divider between sidebar and chat pane on desktop.
                Rectangle {
                    visible: !win.narrow
                    Layout.preferredWidth: 1
                    Layout.fillHeight: true
                    color: win.borderColor
                }

                // ── Right Chat Pane ──
                Item {
                    id: chatPane
                    objectName: "chatPane"
                    visible: !win.narrow || backend.hasSelection
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    // Empty state when no conversation is selected on desktop.
                    ColumnLayout {
                        anchors.centerIn: parent
                        width: Math.min(parent.width - 48, 360)
                        spacing: 12
                        visible: !backend.hasSelection

                        Label {
                            Layout.fillWidth: true
                            horizontalAlignment: Text.AlignHCenter
                            text: "OC"
                            font.pixelSize: 28
                            font.bold: true
                        }

                        Label {
                            Layout.fillWidth: true
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.Wrap
                            color: win.mutedText
                            text: qsTr("Select a conversation or press Ctrl+N to send an invite code. Every message uses Hybrid Post-Quantum Double Ratchet encryption.")
                        }
                    }

                    // Active conversation layout.
                    ColumnLayout {
                        anchors.fill: parent
                        spacing: 0
                        visible: backend.hasSelection

                        // Chat header bar.
                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 60
                            color: theme.background

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 12
                                anchors.rightMargin: 12
                                spacing: 10

                                ToolButton {
                                    objectName: "backButton"
                                    visible: win.narrow
                                    text: "\u2190"
                                    font.pixelSize: 18
                                    onClicked: backend.clearSelection()
                                }

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 2

                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 8

                                        Label {
                                            objectName: "chatTitle"
                                            textFormat: Text.PlainText
                                            text: backend.selectedConversation.title || ""
                                            font.pixelSize: 16
                                            font.bold: true
                                            elide: Text.ElideRight
                                        }

                                        Rectangle {
                                            visible: backend.selectedConversation.verified === true
                                            Layout.preferredWidth: verBadge.implicitWidth + 12
                                            Layout.preferredHeight: 20
                                            radius: Math.min(4, theme.radius)
                                            color: Qt.alpha(win.okColor, 0.18)

                                            Label {
                                                id: verBadge
                                                anchors.centerIn: parent
                                                textFormat: Text.PlainText
                                                text: qsTr("Verified")
                                                font.pixelSize: 11
                                                font.bold: true
                                                color: win.okColor
                                            }
                                        }

                                        Rectangle {
                                            visible: backend.mailboxes.length > 1 && !!backend.selectedMailboxId
                                            Layout.preferredWidth: headerMb.implicitWidth + 10
                                            Layout.preferredHeight: 20
                                            radius: Math.min(4, theme.radius)
                                            color: Qt.alpha(theme.foreground, 0.1)

                                            Label {
                                                id: headerMb
                                                anchors.centerIn: parent
                                                textFormat: Text.PlainText
                                                text: backend.selectedMailboxId
                                                font.pixelSize: 11
                                                color: win.mutedText
                                            }
                                        }
                                    }

                                    Label {
                                        Layout.fillWidth: true
                                        font.pixelSize: 11
                                        color: win.mutedText
                                        elide: Text.ElideRight
                                        text: backend.selectedConversation.kind === "group"
                                              ? qsTr("Encrypted group (%Ln members)", "", (backend.selectedConversation.members || []).length)
                                              : qsTr("Hybrid PQC E2EE")
                                    }
                                }

                                Button {
                                    objectName: "verifyButton"
                                    visible: !win.narrow && backend.selectedConversation.kind === "dm"
                                    text: qsTr("Verify")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    onClicked: verifyDialog.open()
                                }

                                Button {
                                    objectName: "mediaPermitButton"
                                    visible: !win.narrow && backend.selectedConversation.kind === "dm"
                                    text: qsTr("Media")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    onClicked: permitDialog.open()
                                }

                                Button {
                                    objectName: "eraseButton"
                                    visible: !win.narrow
                                    text: qsTr("Erase")
                                    flat: true
                                    Material.roundedScale: theme.radius
                                    onClicked: eraseDialog.open()
                                }

                                ToolButton {
                                    id: mobileMenuBtn
                                    objectName: "mobileMenuButton"
                                    visible: win.narrow
                                    implicitWidth: 36
                                    implicitHeight: 36
                                    text: "\u22ef"
                                    font.pixelSize: 18
                                    onClicked: mobileActionsMenu.open()

                                    Menu {
                                        id: mobileActionsMenu
                                        y: mobileMenuBtn.height
                                        Material.roundedScale: theme.radius

                                        MenuItem {
                                            visible: backend.selectedConversation.kind === "dm"
                                            height: visible ? implicitHeight : 0
                                            text: qsTr("Verify")
                                            onTriggered: verifyDialog.open()
                                        }
                                        MenuItem {
                                            visible: backend.selectedConversation.kind === "dm"
                                            height: visible ? implicitHeight : 0
                                            text: qsTr("Media")
                                            onTriggered: permitDialog.open()
                                        }
                                        MenuItem {
                                            text: qsTr("Erase")
                                            onTriggered: eraseDialog.open()
                                        }
                                    }
                                }
                            }
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: win.borderColor
                        }

                        // Status toast banner (saved file path, invite created, or error).
                        Rectangle {
                            objectName: "statusBanner"
                            Layout.fillWidth: true
                            Layout.preferredHeight: visible ? statusRow.implicitHeight + 12 : 0
                            visible: backend.statusMessage.length > 0
                            color: backend.statusIsError ? Qt.alpha(win.dangerColor, 0.18) : Qt.alpha(theme.accent, 0.14)

                            RowLayout {
                                id: statusRow
                                anchors.fill: parent
                                anchors.leftMargin: 14
                                anchors.rightMargin: 10
                                spacing: 8

                                Label {
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    text: backend.statusMessage
                                    color: backend.statusIsError ? win.dangerColor : theme.foreground
                                    font.pixelSize: 12
                                    wrapMode: Text.Wrap
                                }

                                ToolButton {
                                    text: "\u00d7"
                                    onClicked: backend.clearStatus()
                                }
                            }
                        }

                        // Message transcript.
                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            ListView {
                                id: messageList
                                objectName: "messageList"
                                anchors.fill: parent
                                anchors.leftMargin: 16
                                anchors.rightMargin: 16
                                anchors.topMargin: 12
                                anchors.bottomMargin: 12
                                clip: true
                                spacing: 8
                                model: backend.messages
                                onCountChanged: Qt.callLater(positionViewAtEnd)

                                delegate: Item {
                                    required property var modelData
                                    readonly property bool out: modelData.outgoing === true
                                    readonly property bool isMedia: modelData.kind === "file" || modelData.kind === "voice"

                                    width: ListView.view.width
                                    height: bubble.implicitHeight

                                    Rectangle {
                                        id: bubble
                                        anchors.right: out ? parent.right : undefined
                                        anchors.left: out ? undefined : parent.left
                                        width: Math.min(parent.width * 0.78, Math.max(140, bubbleCol.implicitWidth + 24))
                                        implicitHeight: bubbleCol.implicitHeight + 18
                                        radius: Math.max(4, Math.min(12, theme.radius > 0 ? theme.radius : 4))
                                        color: out ? theme.accent : win.incomingBubbleColor

                                        ColumnLayout {
                                            id: bubbleCol
                                            anchors.fill: parent
                                            anchors.margins: 10
                                            spacing: 4

                                            Label {
                                                visible: !out && backend.selectedConversation.kind === "group"
                                                textFormat: Text.PlainText
                                                text: modelData.sender
                                                font.pixelSize: 11
                                                font.bold: true
                                                color: theme.accent
                                            }

                                            Label {
                                                objectName: "messageBody"
                                                Layout.fillWidth: true
                                                textFormat: Text.PlainText
                                                text: modelData.body
                                                wrapMode: Text.Wrap
                                                color: out ? theme.accentForeground : theme.foreground
                                                font.pixelSize: 14
                                            }

                                            // Explicit manual Save button for encrypted files & Opus voice notes (never auto-opened).
                                            RowLayout {
                                                visible: isMedia
                                                Layout.fillWidth: true
                                                spacing: 8

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: modelData.kind === "voice" ? qsTr("Opus voice note") : qsTr("Encrypted file")
                                                    font.pixelSize: 11
                                                    color: out ? Qt.alpha(theme.accentForeground, 0.8) : win.mutedText
                                                }

                                                Button {
                                                    id: saveMediaBtn
                                                    text: qsTr("Save")
                                                    flat: true
                                                    implicitHeight: 28
                                                    Material.roundedScale: theme.radius
                                                    onClicked: backend.downloadMedia(modelData.id)
                                                    contentItem: Label {
                                                        text: saveMediaBtn.text
                                                        font.pixelSize: 12
                                                        font.bold: true
                                                        color: out ? theme.accentForeground : theme.accent
                                                        horizontalAlignment: Text.AlignHCenter
                                                        verticalAlignment: Text.AlignVCenter
                                                    }
                                                }
                                            }

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 6

                                                Item { Layout.fillWidth: true }

                                                Label {
                                                    text: win.formatTime(modelData.timestampMs)
                                                    font.pixelSize: 10
                                                    color: out ? Qt.alpha(theme.accentForeground, 0.78) : win.mutedText
                                                }

                                                Label {
                                                    visible: out
                                                    text: win.statusGlyph(modelData.status)
                                                    font.pixelSize: 11
                                                    font.bold: true
                                                    color: (modelData.status === "expired" || modelData.status === "rejected")
                                                           ? win.dangerColor
                                                           : Qt.alpha(theme.accentForeground, 0.9)
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            Label {
                                anchors.centerIn: parent
                                visible: backend.messages.length === 0
                                text: qsTr("No messages yet. Say hello.")
                                color: win.mutedText
                            }
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: win.borderColor
                        }

                        // Composer bar.
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.margins: 10
                            spacing: 8

                            ToolButton {
                                objectName: "attachFileButton"
                                text: qsTr("File")
                                font.pixelSize: 12
                                ToolTip.visible: hovered
                                ToolTip.text: qsTr("Attach encrypted file (Ctrl+O)")
                                onClicked: backend.pickAndSendFile()
                            }

                            ToolButton {
                                objectName: "attachVoiceButton"
                                text: qsTr("Voice")
                                font.pixelSize: 12
                                ToolTip.visible: hovered
                                ToolTip.text: qsTr("Attach Opus voice note")
                                onClicked: backend.pickAndSendVoice()
                            }

                            TextField {
                                id: composerField
                                objectName: "composerField"
                                Layout.fillWidth: true
                                placeholderText: qsTr("Message...")
                                Component.onCompleted: text = backend.currentDraft
                                onTextChanged: {
                                    if (text !== backend.currentDraft)
                                        backend.currentDraft = text
                                }
                                onAccepted: {
                                    if (text.trim() !== "" && !backend.sending) {
                                        backend.currentDraft = text
                                        backend.submitCurrentDraft()
                                    }
                                }
                                Connections {
                                    target: backend
                                    function onCurrentDraftChanged() {
                                        if (composerField.text !== backend.currentDraft)
                                            composerField.text = backend.currentDraft
                                    }
                                }
                            }

                            Button {
                                id: sendButton
                                objectName: "sendButton"
                                text: qsTr("Send")
                                highlighted: true
                                enabled: composerField.text.trim().length > 0 && !backend.sending
                                Material.roundedScale: theme.radius
                                onClicked: {
                                    backend.currentDraft = composerField.text
                                    backend.submitCurrentDraft()
                                    composerField.forceActiveFocus()
                                }
                                contentItem: Label {
                                    textFormat: Text.PlainText
                                    text: sendButton.text
                                    font: sendButton.font
                                    color: theme.accentForeground
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // ── Invite & Accept Code Dialog (Zero-SMTP copy-paste + QR + optional email) ──
    Dialog {
        id: inviteDialog
        objectName: "inviteDialog"
        anchors.centerIn: Overlay.overlay
        width: Math.min(440, win.width - 32)
        modal: true
        title: qsTr("Invite or Add Contact")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Close
        onOpened: acceptTokenField.forceActiveFocus()

        ColumnLayout {
            width: parent.width
            spacing: 12
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                text: qsTr("Generate a one-time invite code to copy or scan via QR, or paste a code you received.")
                wrapMode: Text.Wrap
                color: win.mutedText
                font.pixelSize: 12
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Button {
                    id: genInviteBtn
                    objectName: "generateInviteButton"
                    text: qsTr("Generate Code")
                    highlighted: true
                    Material.roundedScale: theme.radius
                    onClicked: backend.issueInviteCode(backend.activeMailboxId)
                    contentItem: Label {
                        text: genInviteBtn.text
                        font: genInviteBtn.font
                        color: theme.accentForeground
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    visible: backend.lastInviteToken.length > 0
                    text: qsTr("Copy Code")
                    Material.roundedScale: theme.radius
                    onClicked: backend.copyToClipboard(backend.lastInviteToken)
                }
            }

            Rectangle {
                Layout.fillWidth: true
                implicitHeight: inviteCodeCol.implicitHeight + 16
                visible: backend.lastInviteToken.length > 0
                radius: Math.min(6, theme.radius)
                color: win.elevatedColor

                ColumnLayout {
                    id: inviteCodeCol
                    anchors.fill: parent
                    anchors.margins: 8
                    spacing: 8

                    Label {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: backend.lastInviteToken
                        font.family: "monospace"
                        font.pixelSize: 12
                        wrapMode: Text.WrapAnywhere
                    }

                    Image {
                        Layout.alignment: Qt.AlignHCenter
                        Layout.preferredWidth: 160
                        Layout.preferredHeight: 160
                        fillMode: Image.PreserveAspectFit
                        smooth: false
                        source: backend.qrUrl(backend.lastInviteToken)
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                TextField {
                    id: acceptTokenField
                    objectName: "acceptTokenField"
                    Layout.fillWidth: true
                    placeholderText: qsTr("Paste received invite code")
                    onAccepted: {
                        if (text.trim() !== "") {
                            backend.acceptInvite(backend.activeMailboxId, text)
                            text = ""
                            inviteDialog.close()
                        }
                    }
                }

                Button {
                    text: qsTr("Accept")
                    Material.roundedScale: theme.radius
                    enabled: acceptTokenField.text.trim().length > 0
                    onClicked: {
                        backend.acceptInvite(backend.activeMailboxId, acceptTokenField.text)
                        acceptTokenField.text = ""
                        inviteDialog.close()
                    }
                }
            }
        }
    }

    // ── New Encrypted Group Dialog ──
    Dialog {
        id: groupDialog
        objectName: "groupDialog"
        anchors.centerIn: Overlay.overlay
        width: Math.min(380, win.width - 32)
        modal: true
        title: qsTr("New Encrypted Group")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Ok | Dialog.Cancel
        onOpened: { groupNameField.text = ""; groupMembersField.text = ""; groupNameField.forceActiveFocus() }
        onAccepted: {
            if (groupNameField.text.trim() !== "" && groupMembersField.text.trim() !== "")
                backend.createGroup(backend.activeMailboxId, groupNameField.text, groupMembersField.text)
        }

        ColumnLayout {
            width: parent.width
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            TextField {
                id: groupNameField
                Layout.fillWidth: true
                placeholderText: qsTr("Group name")
            }

            TextField {
                id: groupMembersField
                Layout.fillWidth: true
                placeholderText: qsTr("Members (comma-separated profiles)")
                onAccepted: groupDialog.accept()
            }
        }
    }

    // ── Safety Fingerprint Verification & QR Dialog ──
    Dialog {
        id: verifyDialog
        objectName: "verifyDialog"
        anchors.centerIn: Overlay.overlay
        width: Math.min(460, win.width - 32)
        modal: true
        title: qsTr("Safety Fingerprints")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Close
        onOpened: backend.refreshPeerDevices()

        ColumnLayout {
            width: parent.width
            spacing: 12
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                text: qsTr("Compare these fingerprints in person or over a trusted call before marking a device verified.")
                wrapMode: Text.Wrap
                color: win.mutedText
                font.pixelSize: 12
            }

            Label {
                visible: backend.peerDevices.length === 0
                text: qsTr("No devices found for this contact.")
                color: win.mutedText
            }

            Repeater {
                model: backend.peerDevices
                delegate: Rectangle {
                    required property var modelData
                    Layout.fillWidth: true
                    implicitHeight: devCol.implicitHeight + 16
                    radius: Math.min(6, theme.radius)
                    color: win.elevatedColor

                    ColumnLayout {
                        id: devCol
                        anchors.fill: parent
                        anchors.margins: 8
                        spacing: 6

                        RowLayout {
                            Layout.fillWidth: true
                            Label {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: modelData.deviceId
                                font.family: "monospace"
                                font.pixelSize: 11
                                elide: Text.ElideMiddle
                            }
                            Label {
                                textFormat: Text.PlainText
                                text: modelData.trusted ? qsTr("Verified") : qsTr("Unverified")
                                font.pixelSize: 11
                                font.bold: true
                                color: modelData.trusted ? win.okColor : win.warnColor
                            }
                        }

                        Label {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: backend.formatFingerprint(modelData.fingerprint)
                            font.family: "monospace"
                            font.pixelSize: 11
                            wrapMode: Text.Wrap
                        }

                        Image {
                            Layout.alignment: Qt.AlignHCenter
                            Layout.preferredWidth: 136
                            Layout.preferredHeight: 136
                            fillMode: Image.PreserveAspectFit
                            smooth: false
                            source: backend.qrUrl("oc-fp:" + (backend.selectedConversation.title || "") + ":" + modelData.deviceId + ":" + modelData.fingerprint)
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8

                            Button {
                                text: qsTr("Copy")
                                flat: true
                                Material.roundedScale: theme.radius
                                onClicked: backend.copyToClipboard(modelData.fingerprint)
                            }

                            Item { Layout.fillWidth: true }

                            Button {
                                id: markTrustedBtn
                                visible: !modelData.trusted
                                text: qsTr("Mark Verified")
                                highlighted: true
                                Material.roundedScale: theme.radius
                                onClicked: backend.verifyDevice(backend.selectedMailboxId,
                                                                backend.selectedConversation.title || "",
                                                                modelData.deviceId,
                                                                modelData.fingerprint)
                                contentItem: Label {
                                    text: markTrustedBtn.text
                                    font: markTrustedBtn.font
                                    color: theme.accentForeground
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // ── Directional Opt-In Media Permit Dialog ──
    Dialog {
        id: permitDialog
        objectName: "permitDialog"
        anchors.centerIn: Overlay.overlay
        width: Math.min(400, win.width - 32)
        modal: true
        title: qsTr("Media Permissions")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Close
        onOpened: {
            allowFileBox.checked = backend.selectedPeerPermit.allowFile === true
            allowVoiceBox.checked = backend.selectedPeerPermit.allowVoice === true
            onlineOnlyBox.checked = backend.selectedPeerPermit.onlineOnly === true
        }

        ColumnLayout {
            width: parent.width
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                textFormat: Text.PlainText
                text: qsTr("Choose what %1 is allowed to send you. Media is off by default and signed with your identity key.").arg(backend.selectedConversation.title || "")
                wrapMode: Text.Wrap
                color: win.mutedText
                font.pixelSize: 12
            }

            CheckBox {
                id: allowFileBox
                text: qsTr("Allow photos and encrypted files")
            }

            CheckBox {
                id: allowVoiceBox
                text: qsTr("Allow Opus voice notes")
            }

            CheckBox {
                id: onlineOnlyBox
                text: qsTr("Only deliver while I am online")
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                Button {
                    text: qsTr("Revoke")
                    flat: true
                    Material.roundedScale: theme.radius
                    onClicked: {
                        backend.revokeMediaPermit(backend.selectedMailboxId, backend.selectedConversation.title || "")
                        permitDialog.close()
                    }
                }

                Item { Layout.fillWidth: true }

                Button {
                    id: savePermitBtn
                    text: qsTr("Save Permit")
                    highlighted: true
                    enabled: allowFileBox.checked || allowVoiceBox.checked
                    Material.roundedScale: theme.radius
                    onClicked: {
                        backend.grantMediaPermit(backend.selectedMailboxId,
                                                 backend.selectedConversation.title || "",
                                                 allowFileBox.checked,
                                                 allowVoiceBox.checked,
                                                 onlineOnlyBox.checked)
                        permitDialog.close()
                    }
                    contentItem: Label {
                        text: savePermitBtn.text
                        font: savePermitBtn.font
                        color: theme.accentForeground
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }

    // ── Local Secure Erase Confirmation Dialog ──
    Dialog {
        id: eraseDialog
        objectName: "eraseDialog"
        anchors.centerIn: Overlay.overlay
        width: Math.min(400, win.width - 32)
        modal: true
        title: qsTr("Erase Local Chat History")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Ok | Dialog.Cancel
        onAccepted: backend.eraseSelectedConversation()

        ColumnLayout {
            width: parent.width
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                textFormat: Text.PlainText
                text: qsTr("Permanently erase local messages and downloaded OC copies for %1 on this device? Your original files and encrypted session remain intact.").arg(backend.selectedConversation.title || "")
                wrapMode: Text.Wrap
            }
        }
    }

    // ── Keyboard Shortcuts Overlay ──
    Popup {
        id: helpPopup
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }

        ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                text: qsTr("Keyboard Shortcuts")
                font.pixelSize: 16
                font.bold: true
            }

            Repeater {
                model: [
                    { keys: "Ctrl+K", action: qsTr("Search contacts and chats") },
                    { keys: "Ctrl+Up / Down", action: qsTr("Switch conversation") },
                    { keys: "Ctrl+N", action: qsTr("Invite or accept code") },
                    { keys: "Ctrl+G", action: qsTr("New encrypted group") },
                    { keys: "Ctrl+I", action: qsTr("Verify safety fingerprints") },
                    { keys: "Ctrl+M", action: qsTr("Manage media permissions") },
                    { keys: "Ctrl+O", action: qsTr("Attach encrypted file") },
                    { keys: "F1 / ?", action: qsTr("Show or hide the shortcuts") },
                    { keys: "Ctrl+Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 112
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                    }
                    Label { text: modelData.action }
                }
            }
        }
    }
}
