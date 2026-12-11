#include "qrprovider.h"

#include <QColor>
#include <QPainter>
#include <QUrl>

#ifdef OC_HAVE_QRENCODE
#include <qrencode.h>
#endif

QrImageProvider::QrImageProvider() : QQuickImageProvider(QQuickImageProvider::Image) {}

QImage QrImageProvider::requestImage(const QString &id, QSize *size, const QSize &requestedSize) {
    const QString payload = QUrl::fromPercentEncoding(id.toUtf8());
    const int target = requestedSize.isValid() ? qMax(requestedSize.width(), requestedSize.height()) : 240;
    QImage img = renderQr(payload, qBound(96, target, 1024));
    if (size)
        *size = img.size();
    return img;
}

QImage QrImageProvider::renderQr(const QString &payload, int targetSize) {
    if (payload.isEmpty())
        return QImage();

#ifdef OC_HAVE_QRENCODE
    const QByteArray utf8 = payload.toUtf8();
    QRcode *code = QRcode_encodeString(utf8.constData(), 0, QR_ECLEVEL_M, QR_MODE_8, 1);
    if (!code)
        return QImage();

    const int quiet = 4;
    const int modules = code->width + quiet * 2;
    const int scale = qMax(1, targetSize / modules);
    const int dim = modules * scale;

    QImage img(dim, dim, QImage::Format_RGB32);
    img.fill(Qt::white);

    QPainter painter(&img);
    painter.setPen(Qt::NoPen);
    painter.setBrush(Qt::black);
    for (int y = 0; y < code->width; ++y) {
        for (int x = 0; x < code->width; ++x) {
            if (code->data[y * code->width + x] & 1)
                painter.drawRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
        }
    }
    QRcode_free(code);
    return img;
#else
    Q_UNUSED(targetSize)
    return QImage();
#endif
}
