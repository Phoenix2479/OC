#pragma once

#include <QObject>
#include <QString>
#include <QStringList>
#include <functional>

// Abstract file picker so production uses xdg-desktop-portal over D-Bus
// without falling back to non-native Qt dialogs, and tests inject a fake.
class FilePicker : public QObject {
    Q_OBJECT

public:
    explicit FilePicker(QObject *parent = nullptr) : QObject(parent) {}
    ~FilePicker() override = default;

    // Opens a single-file selection dialog and calls `done` with the local path
    // (or empty string if cancelled / unavailable) and an optional error string.
    virtual void pickOpenFile(const QString &title,
                              const QString &filterName,
                              const QStringList &patterns,
                              std::function<void(const QString &path, const QString &error)> done) = 0;
};
