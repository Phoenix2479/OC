#pragma once

#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusServiceWatcher>
#include <QHash>
#include <QTimer>

#include "filepicker.h"

// Native file chooser via org.freedesktop.portal.FileChooser over session D-Bus.
// Handles portal restarts/timeouts cleanly without blocking the GUI thread.
class PortalFilePicker : public FilePicker {
    Q_OBJECT

public:
    explicit PortalFilePicker(QObject *parent = nullptr);
    ~PortalFilePicker() override;

    void pickOpenFile(const QString &title,
                      const QString &filterName,
                      const QStringList &patterns,
                      std::function<void(const QString &path, const QString &error)> done) override;

private slots:
    void handlePortalResponse(uint response, const QVariantMap &results, const QDBusMessage &message);
    void handleServiceUnregistered(const QString &service);

private:
    struct PendingRequest {
        std::function<void(const QString &, const QString &)> callback;
        QTimer *timeout = nullptr;
    };

    void finishRequest(const QString &handlePath, const QString &path, const QString &error);

    QDBusServiceWatcher m_watcher;
    QHash<QString, PendingRequest> m_pending;
    quint64 m_counter = 0;
};
