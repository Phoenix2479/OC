#pragma once

#include <QImage>
#include <QQuickImageProvider>
#include <QString>

// Renders crisp black-on-white QR codes on demand for `image://qr/<encoded>`
// (used for zero-SMTP invite tokens, enrollment URIs, and safety fingerprints).
class QrImageProvider : public QQuickImageProvider {
public:
    QrImageProvider();
    QImage requestImage(const QString &id, QSize *size, const QSize &requestedSize) override;
    static QImage renderQr(const QString &payload, int targetSize = 240);
};
