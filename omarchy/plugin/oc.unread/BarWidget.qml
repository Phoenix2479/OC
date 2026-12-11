import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

BarWidget {
  id: root
  moduleName: "oc.unread"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  property bool daemonConnected: false
  property string linkState: "disconnected"
  property int totalUnread: 0
  property var unreadConversations: []
  property bool popupOpen: false

  function close() {
    popupOpen = false
  }

  // Neutralize untrusted markup characters before passing dynamic text to any
  // shared Omarchy component (such as tooltips) whose Text format we cannot set.
  function sanitizePlain(raw, maxLen) {
    var s = String(raw || "").replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
    s = s.replace(/[<>]/g, "")
    s = s.trim()
    if (maxLen > 0 && s.length > maxLen)
      return s.slice(0, maxLen)
    return s
  }

  function applySnapshot(line) {
    if (!line || line.length > 16384)
      return
    var parsed = null
    try {
      parsed = JSON.parse(line)
    } catch (e) {
      return
    }
    if (!parsed || typeof parsed !== "object")
      return

    root.daemonConnected = parsed.connected === true
    var st = String(parsed.state || "disconnected")
    if (st === "connected" || st === "reconnecting" || st === "offline" || st === "disconnected")
      root.linkState = st
    else
      root.linkState = "disconnected"

    var count = Number(parsed.total_unread || 0)
    root.totalUnread = (isFinite(count) && count >= 0) ? Math.min(9999, Math.floor(count)) : 0

    var list = []
    if (Array.isArray(parsed.conversations)) {
      var cap = Math.min(parsed.conversations.length, 8)
      for (var i = 0; i < cap; i++) {
        var entry = parsed.conversations[i]
        if (!entry || typeof entry !== "object")
          continue
        var unread = Number(entry.unread_count || 0)
        if (!isFinite(unread) || unread <= 0)
          continue
        list.push({
          title: root.sanitizePlain(entry.title, 48),
          mailbox: root.sanitizePlain(entry.mailbox_id, 24),
          unread: Math.min(999, Math.floor(unread)),
          verified: entry.verified === true
        })
      }
    }
    root.unreadConversations = list
  }

  function stateLabel() {
    if (root.linkState === "connected")
      return strings.t("popup.state.connected")
    if (root.linkState === "reconnecting")
      return strings.t("popup.state.reconnecting")
    if (root.linkState === "offline")
      return strings.t("popup.state.offline")
    return strings.t("popup.state.disconnected")
  }

  function tooltipLabel() {
    if (root.totalUnread > 0)
      return root.sanitizePlain(
        strings.tn("tooltip.unread", root.totalUnread).arg(Commons.I18n.formatNumber(root.totalUnread)),
        96
      )
    if (root.daemonConnected)
      return root.sanitizePlain(strings.t("tooltip.connected"), 96)
    return root.sanitizePlain(strings.t("tooltip.disconnected"), 96)
  }

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  // Event-driven IPC watcher — sleeps on ocd's Unix socket with zero polling.
  Process {
    id: statusStream
    running: true
    command: ["ochat", "bar-status", "--watch"]
    stdout: SplitParser {
      onRead: function(line) {
        root.applySnapshot(String(line).trim())
      }
    }
    onExited: function() {
      root.daemonConnected = false
      root.linkState = "disconnected"
    }
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    active: root.totalUnread > 0
    text: root.totalUnread > 0
          ? ("\u{F0B79} " + Commons.I18n.formatNumber(root.totalUnread))
          : "\u{F0B79}"
    tooltipText: root.tooltipLabel()
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton || mouseButton === Qt.MiddleButton) {
        root.popupOpen = false
        Quickshell.execDetached(["oc-app"])
      } else {
        root.popupOpen = !root.popupOpen
      }
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(280))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(8)

      Text {
        width: parent.width
        textFormat: Text.PlainText
        text: strings.t("popup.title")
        color: Commons.Color.popups.text
        font.family: Style.font.family
        font.pixelSize: Style.font.subtitle
        font.bold: true
        elide: Text.ElideRight
      }

      Text {
        width: parent.width
        textFormat: Text.PlainText
        text: root.stateLabel()
        color: Commons.Color.popups.text
        opacity: 0.72
        font.family: Style.font.family
        font.pixelSize: Style.font.bodySmall
        wrapMode: Text.Wrap
      }

      Text {
        width: parent.width
        textFormat: Text.PlainText
        text: root.totalUnread > 0
              ? strings.tn("popup.unreadCount", root.totalUnread).arg(Commons.I18n.formatNumber(root.totalUnread))
              : strings.t("popup.allCaughtUp")
        color: Commons.Color.popups.text
        font.family: Style.font.family
        font.pixelSize: Style.font.body
        font.bold: root.totalUnread > 0
      }

      Repeater {
        model: root.unreadConversations
        delegate: Row {
          required property var modelData
          width: column.width
          spacing: Style.space(8)

          Text {
            width: parent.width - unreadBadge.implicitWidth - Style.space(8)
            textFormat: Text.PlainText
            text: modelData.title
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.body
            elide: Text.ElideRight
          }

          Text {
            id: unreadBadge
            textFormat: Text.PlainText
            text: Commons.I18n.formatNumber(modelData.unread)
            color: Commons.Color.accent
            font.family: Style.font.family
            font.pixelSize: Style.font.body
            font.bold: true
          }
        }
      }

      Row {
        width: parent.width
        spacing: Style.space(8)

        Rectangle {
          width: (parent.width - Style.space(8)) / 2
          height: Style.space(32)
          radius: Math.min(4, Style.cornerRadius)
          color: Commons.Color.accent

          Text {
            anchors.centerIn: parent
            textFormat: Text.PlainText
            text: strings.t("popup.openGui")
            color: Commons.Color.background
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            font.bold: true
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              root.popupOpen = false
              Quickshell.execDetached(["oc-app"])
            }
          }
        }

        Rectangle {
          width: (parent.width - Style.space(8)) / 2
          height: Style.space(32)
          radius: Math.min(4, Style.cornerRadius)
          color: Style.normalFill

          Text {
            anchors.centerIn: parent
            textFormat: Text.PlainText
            text: strings.t("popup.openTui")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: {
              root.popupOpen = false
              Quickshell.execDetached(["xdg-terminal-exec", "oc"])
            }
          }
        }
      }
    }
  }
}
