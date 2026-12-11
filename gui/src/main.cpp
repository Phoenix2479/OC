// oc-app — native Omarchy Qt Quick client for OC end-to-end encrypted messaging.

#include <QGuiApplication>
#include <QIcon>
#include <QKeySequence>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTextStream>
#include <QTimer>
#include <QUrl>

#include "backend.h"
#include "portalfilepicker.h"
#include "qrprovider.h"
#include "theme.h"
#include "translator.h"

namespace {

constexpr auto kVersion = "0.2.0";

void printHelp() {
    QTextStream out(stdout);
    out << "oc-app " << kVersion << " — native Omarchy desktop & phone client for OC\n\n"
        << "Usage:\n"
        << "  oc-app [options]\n\n"
        << "Options:\n"
        << "  --socket <path>   Connect to a specific ocd Unix socket (default: $XDG_RUNTIME_DIR/oc/daemon.sock)\n"
        << "  --demo            Run with sample in-memory conversations (no daemon needed)\n"
        << "  -v, --version     Show version and exit\n"
        << "  -h, --help        Show this help and exit\n";
}

} // namespace

int main(int argc, char *argv[]) {
    QString socketPath;
    bool demoMode = qEnvironmentVariableIntValue("OC_APP_DEMO") == 1;

    for (int i = 1; i < argc; ++i) {
        const QString arg = QString::fromLocal8Bit(argv[i]);
        if (arg == "-h" || arg == "--help") {
            printHelp();
            return 0;
        }
        if (arg == "-v" || arg == "--version") {
            QTextStream(stdout) << "oc-app " << kVersion << "\n";
            return 0;
        }
        if (arg == "--demo") {
            demoMode = true;
        } else if (arg == "--socket" && i + 1 < argc) {
            socketPath = QString::fromLocal8Bit(argv[++i]);
        } else if (arg.startsWith("--socket=")) {
            socketPath = arg.mid(9);
        }
    }

    QGuiApplication app(argc, argv);
    app.setApplicationName("oc-app");
    app.setApplicationVersion(kVersion);

    // Matches the window to oc-app.desktop, so the compositor (Wayland app_id)
    // and the launcher pick up the installed icon. The compiled-in copy covers
    // a run from build/, and needs qt6-svg's icon engine.
    app.setDesktopFileName("oc-app");
    app.setWindowIcon(QIcon::fromTheme("oc-app", QIcon(":/oc-app.svg")));

    QQuickStyle::setStyle("Material");

    // Installed before anything is translated, and every qsTr() binding is
    // re-evaluated when the Omarchy language changes.
    Translator translator;
    app.installTranslator(&translator);

    Theme theme;
    PortalFilePicker filePicker;
    Backend backend(socketPath, &filePicker, demoMode);

    QQmlApplicationEngine engine;
    engine.addImageProvider("qr", new QrImageProvider);
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    // `omarchy agent look app` runs the app offscreen with these set, to see
    // the window without a display: size it to OMARCHY_LOOK_SIZE when given,
    // press the keys in OMARCHY_LOOK_KEYS through the window's Shortcuts,
    // save it once it has settled, and quit.
    if (const QString shot = qEnvironmentVariable("OMARCHY_LOOK_SCREENSHOT"); !shot.isEmpty()) {
        const QStringList size = qEnvironmentVariable("OMARCHY_LOOK_SIZE").split('x');
        if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()); window && size.size() == 2)
            window->resize(size[0].toInt(), size[1].toInt());
        const QStringList keys = qEnvironmentVariable("OMARCHY_LOOK_KEYS").split(' ', Qt::SkipEmptyParts);
        for (int i = 0; i < keys.size(); ++i) {
            QTimer::singleShot(800 + i * 300, &app, [&engine, key = QKeySequence(keys[i])] {
                for (QObject *shortcut : engine.rootObjects().constFirst()->findChildren<QObject *>()) {
                    if (qstrcmp(shortcut->metaObject()->className(), "QQuickShortcut") == 0
                        && shortcut->property("enabled").toBool()
                        && QKeySequence(shortcut->property("sequence").toString()) == key) {
                        QMetaObject::invokeMethod(shortcut, "activated");
                        break;
                    }
                }
            });
        }
        const int delay = qEnvironmentVariableIsSet("OMARCHY_LOOK_DELAY_MS") ? qEnvironmentVariableIntValue("OMARCHY_LOOK_DELAY_MS") : 1500;
        QTimer::singleShot(800 + keys.size() * 300 + delay, &app, [&engine, shot] {
            if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()))
                window->grabWindow().save(shot);
            QCoreApplication::quit();
        });
    }

    return app.exec();
}
