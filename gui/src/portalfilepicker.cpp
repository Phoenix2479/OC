#include "portalfilepicker.h"

#include <QCoreApplication>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusReply>
#include <QUrl>

namespace {

constexpr auto kPortalService = "org.freedesktop.portal.Desktop";
constexpr auto kPortalPath = "/org/freedesktop/portal/desktop";
constexpr auto kFileChooserIface = "org.freedesktop.portal.FileChooser";
constexpr auto kRequestIface = "org.freedesktop.portal.Request";

struct PortalFilterRule {
    uint type = 0; // 0 = glob pattern
    QString pattern;
};

struct PortalFilter {
    QString name;
    QList<PortalFilterRule> rules;
};

using PortalFilterList = QList<PortalFilter>;

QDBusArgument &operator<<(QDBusArgument &arg, const PortalFilterRule &rule) {
    arg.beginStructure();
    arg << rule.type << rule.pattern;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, PortalFilterRule &rule) {
    arg.beginStructure();
    arg >> rule.type >> rule.pattern;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const PortalFilter &filter) {
    arg.beginStructure();
    arg << filter.name << filter.rules;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, PortalFilter &filter) {
    arg.beginStructure();
    arg >> filter.name >> filter.rules;
    arg.endStructure();
    return arg;
}

void registerPortalMetaTypes() {
    static bool registered = false;
    if (registered)
        return;
    qDBusRegisterMetaType<PortalFilterRule>();
    qDBusRegisterMetaType<QList<PortalFilterRule>>();
    qDBusRegisterMetaType<PortalFilter>();
    qDBusRegisterMetaType<PortalFilterList>();
    registered = true;
}

QString sanitizeBusName(QString name) {
    if (name.startsWith(':'))
        name.remove(0, 1);
    name.replace('.', '_');
    return name;
}

} // namespace

Q_DECLARE_METATYPE(PortalFilterRule)
Q_DECLARE_METATYPE(PortalFilter)

PortalFilePicker::PortalFilePicker(QObject *parent)
    : FilePicker(parent),
      m_watcher(kPortalService, QDBusConnection::sessionBus(),
                QDBusServiceWatcher::WatchForUnregistration, this) {
    registerPortalMetaTypes();
    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered,
            this, &PortalFilePicker::handleServiceUnregistered);
}

PortalFilePicker::~PortalFilePicker() {
    const QStringList keys = m_pending.keys();
    for (const QString &key : keys)
        finishRequest(key, {}, {});
}

void PortalFilePicker::pickOpenFile(const QString &title,
                                    const QString &filterName,
                                    const QStringList &patterns,
                                    std::function<void(const QString &path, const QString &error)> done) {
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        if (done)
            done({}, tr("Session D-Bus is not available for the file chooser."));
        return;
    }

    const QString token = QString("oc_app_%1_%2").arg(QCoreApplication::applicationPid()).arg(++m_counter);
    const QString senderSegment = sanitizeBusName(bus.baseService());
    const QString expectedHandle = QString("/org/freedesktop/portal/desktop/request/%1/%2")
                                       .arg(senderSegment, token);

    QVariantMap options;
    options.insert("handle_token", token);
    options.insert("modal", true);
    options.insert("multiple", false);
    if (!patterns.isEmpty()) {
        PortalFilter filter;
        filter.name = filterName.isEmpty() ? tr("Files") : filterName;
        for (const QString &pat : patterns)
            filter.rules.append(PortalFilterRule{0u, pat});
        PortalFilterList filters{filter};
        options.insert("filters", QVariant::fromValue(filters));
    }

    PendingRequest pending;
    pending.callback = std::move(done);
    pending.timeout = new QTimer(this);
    pending.timeout->setSingleShot(true);
    // Cancel silently only if the portal never responds after 10 minutes.
    pending.timeout->setInterval(10 * 60 * 1000);
    connect(pending.timeout, &QTimer::timeout, this, [this, expectedHandle] {
        finishRequest(expectedHandle, {}, tr("File chooser timed out."));
    });
    pending.timeout->start();
    m_pending.insert(expectedHandle, std::move(pending));

    bus.connect(kPortalService, expectedHandle, kRequestIface, "Response",
                this, SLOT(handlePortalResponse(uint,QVariantMap,QDBusMessage)));

    QDBusMessage call = QDBusMessage::createMethodCall(
        kPortalService, kPortalPath, kFileChooserIface, "OpenFile");
    call << QString() << title << options;

    auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(call), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, expectedHandle, watcher] {
        watcher->deleteLater();
        QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        if (reply.isError()) {
            finishRequest(expectedHandle, {},
                          tr("Could not open file chooser: %1").arg(reply.error().message()));
            return;
        }
        const QString actualHandle = reply.value().path();
        if (!actualHandle.isEmpty() && actualHandle != expectedHandle && m_pending.contains(expectedHandle)) {
            QDBusConnection bus = QDBusConnection::sessionBus();
            bus.disconnect(kPortalService, expectedHandle, kRequestIface, "Response",
                           this, SLOT(handlePortalResponse(uint,QVariantMap,QDBusMessage)));
            PendingRequest moved = m_pending.take(expectedHandle);
            if (moved.timeout) {
                moved.timeout->disconnect(this);
                connect(moved.timeout, &QTimer::timeout, this, [this, actualHandle] {
                    finishRequest(actualHandle, {}, tr("File chooser timed out."));
                });
            }
            m_pending.insert(actualHandle, std::move(moved));
            bus.connect(kPortalService, actualHandle, kRequestIface, "Response",
                        this, SLOT(handlePortalResponse(uint,QVariantMap,QDBusMessage)));
        }
    });
}

void PortalFilePicker::handlePortalResponse(uint response, const QVariantMap &results,
                                            const QDBusMessage &message) {
    const QString handlePath = message.path();
    if (!m_pending.contains(handlePath))
        return;

    if (response != 0) {
        finishRequest(handlePath, {}, {});
        return;
    }

    const QStringList uris = results.value("uris").toStringList();
    if (uris.isEmpty()) {
        finishRequest(handlePath, {}, {});
        return;
    }
    const QUrl url(uris.constFirst());
    const QString local = url.isLocalFile() ? url.toLocalFile() : uris.constFirst();
    finishRequest(handlePath, local, {});
}

void PortalFilePicker::handleServiceUnregistered(const QString &) {
    const QStringList keys = m_pending.keys();
    for (const QString &key : keys)
        finishRequest(key, {}, tr("Desktop file portal disconnected."));
}

void PortalFilePicker::finishRequest(const QString &handlePath, const QString &path, const QString &error) {
    if (!m_pending.contains(handlePath))
        return;
    QDBusConnection::sessionBus().disconnect(
        kPortalService, handlePath, kRequestIface, "Response",
        this, SLOT(handlePortalResponse(uint,QVariantMap,QDBusMessage)));
    PendingRequest pending = m_pending.take(handlePath);
    if (pending.timeout) {
        pending.timeout->stop();
        pending.timeout->deleteLater();
    }
    if (pending.callback)
        pending.callback(path, error);
}
