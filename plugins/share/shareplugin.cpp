/**
 * SPDX-FileCopyrightText: 2013 Albert Vaca <albertvaka@gmail.com>
 *
 * SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
 */

#include "shareplugin.h"

#include <QDBusConnection>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QMimeData>
#include <QProcess>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryFile>

#include <KApplicationTrader>
#include <KIO/Job>
#include <KIO/MkpathJob>
#include <KIO/OpenUrlJob>
#include <KJobTrackerInterface>
#include <KLocalizedString>
#include <KNotification>
#include <KPluginFactory>
#include <KShell>
#include <KSystemClipboard>

#include "core/daemon.h"
#include "core/filetransferjob.h"
#include "core/notificationserverinfo.h"
#include "plugin_share_debug.h"

K_PLUGIN_CLASS_WITH_JSON(SharePlugin, "kdeconnect_share.json")

SharePlugin::SharePlugin(QObject *parent, const QVariantList &args)
    : KdeConnectPlugin(parent, args)
    , m_compositeJob()
{
}

QUrl SharePlugin::destinationDir() const
{
    const QString defaultDownloadPath = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    QUrl dir = QUrl::fromLocalFile(KShell::tildeExpand(config()->getString(QStringLiteral("incoming_path"), defaultDownloadPath)));

    if (dir.path().contains(QLatin1String("%1"))) {
        dir.setPath(dir.path().arg(device()->name()));
    }

    KJob *job = KIO::mkpath(dir);
    bool ret = job->exec();
    if (!ret) {
        qWarning() << "couldn't create" << dir;
    }

    return dir;
}

QUrl SharePlugin::getFileDestination(const QString filename) const
{
    const QDir destDir(destinationDir().toLocalFile());
    const QString dir = QDir::cleanPath(destDir.absolutePath());
    const QString filePath = QDir::cleanPath(destDir.absoluteFilePath(filename));
    if (!filePath.startsWith(dir + QStringLiteral("/"))) {
        qCWarning(KDECONNECT_PLUGIN_SHARE) << "Directory traversal detected";
        return QUrl();
    }
    return QUrl::fromLocalFile(filePath);
}

static QString cleanFilename(const QString &filename)
{
    int idx = filename.lastIndexOf(QLatin1Char('/'));
    return idx >= 0 ? filename.mid(idx + 1) : filename;
}

void SharePlugin::setDateModified(const QUrl &destination, const qint64 timestamp)
{
    if (timestamp == 0) {
        return;
    }
    QFile receivedFile(destination.toLocalFile());
    if (!receivedFile.exists() || !receivedFile.open(QIODevice::ReadWrite)) {
        return;
    }
    receivedFile.setFileTime(QDateTime::fromMSecsSinceEpoch(timestamp), QFileDevice::FileTime(QFileDevice::FileModificationTime));
}

void SharePlugin::setDateCreated(const QUrl &destination, const qint64 timestamp)
{
    if (timestamp == 0) {
        return;
    }
    QFile receivedFile(destination.toLocalFile());
    if (!receivedFile.exists() || !receivedFile.open(QIODevice::ReadWrite)) {
        return;
    }
    receivedFile.setFileTime(QDateTime::fromMSecsSinceEpoch(timestamp), QFileDevice::FileTime(QFileDevice::FileBirthTime));
}

static bool isWebUrl(QUrl &url)
{
    if (!url.isValid()) {
        return false;
    }
    const QString scheme = url.scheme().toLower();
    return scheme == QStringLiteral("http") || scheme == QStringLiteral("https") || scheme == QStringLiteral("mailto");
}

static bool isShareablePayload(const QUrl &url)
{
    if (!url.isValid()) {
        return false;
    }
    if (url.isLocalFile()) {
        return true;
    }
    if (url.isRelative()) {
        return false;
    }
    QUrl copy = url;
    return isWebUrl(copy);
}

static QUrl normalizedLocalFile(const QUrl &url)
{
    if (!url.isLocalFile()) {
        return QUrl();
    }

    QFileInfo fileInfo(url.toLocalFile());
    if (!fileInfo.exists() || !fileInfo.isFile()) {
        return QUrl();
    }

    const QString canonicalPath = fileInfo.canonicalFilePath();
    if (canonicalPath.isEmpty()) {
        return QUrl();
    }
    return QUrl::fromLocalFile(canonicalPath);
}

static QString payloadKey(const QUrl &url)
{
    if (url.isLocalFile()) {
        QFileInfo fileInfo(url.toLocalFile());
        const QString path = fileInfo.canonicalFilePath().isEmpty() ? QDir::cleanPath(url.toLocalFile()) : fileInfo.canonicalFilePath();
        return QStringLiteral("file:%1").arg(path);
    }
    if (url.isValid()) {
        return QStringLiteral("url:%1").arg(url.toString(QUrl::FullyEncoded));
    }
    return QStringLiteral("invalid:%1").arg(url.toString());
}

static QUrl normalizedPayloadUrl(const QUrl &url)
{
    QUrl payloadUrl = url;
    if (payloadUrl.isRelative()) {
        const QString candidate = payloadUrl.toString(QUrl::FullyDecoded);
        const QFileInfo fileInfo(candidate);
        if (fileInfo.exists()) {
            payloadUrl = QUrl::fromLocalFile(fileInfo.absoluteFilePath());
        } else if (candidate.startsWith(QLatin1Char('/'))) {
            payloadUrl = QUrl::fromLocalFile(QDir::cleanPath(candidate));
        } else {
            payloadUrl = QUrl();
        }
    }
    return payloadUrl;
}

void SharePlugin::receivePacket(const NetworkPacket &np)
{
    qCDebug(KDECONNECT_PLUGIN_SHARE) << "File transfer";

    if (np.hasPayload() || np.has(QStringLiteral("filename"))) {
        //         qCDebug(KDECONNECT_PLUGIN_SHARE) << "receiving file" << filename << "in" << dir << "into" << destination;
        const QString filename = cleanFilename(np.get<QString>(QStringLiteral("filename"), QString::number(QDateTime::currentMSecsSinceEpoch())));
        const QUrl destination = getFileDestination(filename);
        if (destination.isEmpty()) {
            return;
        }
        const qint64 dateCreated = np.get<qint64>(QStringLiteral("creationTime"), QDateTime::currentMSecsSinceEpoch());
        const qint64 dateModified = np.get<qint64>(QStringLiteral("lastModified"), QDateTime::currentMSecsSinceEpoch());
        const bool open = np.get<bool>(QStringLiteral("open"), false);

        // Every incoming file (even ones with no payload, like empty files) goes through the same
        // composite job so it gets counted, auto-renamed and timestamped like any other file.
        if (!m_compositeJob) {
            m_compositeJob = new CompositeFileTransferJob(device(), this);
            m_compositeJob->setProperty("destUrl", destinationDir().toString());
            m_compositeJob->setProperty("immediateProgressReporting", true);
            Daemon::instance()->jobTracker()->registerJob(m_compositeJob);
        }

        FileTransferJob *job = np.createPayloadTransferJob(destination);
        job->setOriginName(device()->name() + QStringLiteral(": ") + filename);
        job->setAutoRenameIfDestinationExists(true);
        connect(job, &KJob::result, this, [this, dateCreated, dateModified, open](KJob *job) -> void {
            finished(job, dateCreated, dateModified, open);
        });
        m_compositeJob->addSubjob(job);

        if (!m_compositeJob->isRunning()) {
            m_compositeJob->start();
        }
    } else if (np.has(QStringLiteral("text"))) {
        QString text = np.get<QString>(QStringLiteral("text"));

        auto mimeData = new QMimeData;
        mimeData->setText(text);
        KSystemClipboard::instance()->setMimeData(mimeData, QClipboard::Clipboard);

        QUrl url;
        QStringList lines = text.split(QStringLiteral("\n"), Qt::SkipEmptyParts);
        if (!lines.isEmpty()) {
            url.setUrl(lines.last().trimmed());
        }

        KNotification *notif = new KNotification(QStringLiteral("textShareReceived"));
        notif->setComponentName(QStringLiteral("kdeconnect"));
        notif->setText(text);
        if (NotificationServerInfo::instance().supportedHints().testFlag(NotificationServerInfo::X_KDE_ORIGIN_NAME)) {
            notif->setTitle(i18nc("@info Some piece of text was received from a connected device", "Shared text copied to clipboard", device()->name()));
            notif->setHint(QStringLiteral("x-kde-origin-name"), device()->name());
        } else {
            notif->setTitle(
                i18nc("@info Some piece of text was received from a connected device", "Shared text from %1 copied to clipboard", device()->name()));
        }

        // Mark this notification so sendnotifications can filter it out and not echo it back to the device
        notif->setHint(QStringLiteral("x-kdeconnect-source-device"), device()->name());

        auto openTextEditor = [this, text, notif] {
            KService::Ptr service = KApplicationTrader::preferredService(QStringLiteral("text/plain"));
            const QString defaultApp = service ? service->desktopEntryName() : QString();

            if (defaultApp == QLatin1String("org.kde.kate") || defaultApp == QLatin1String("org.kde.kwrite")) {
                QProcess *proc = new QProcess();
#ifdef Q_OS_UNIX
                proc->setUnixProcessParameters(QProcess::UnixProcessFlag::CloseFileDescriptors);
#endif
                connect(proc, &QProcess::finished, proc, &QObject::deleteLater);
                if (const QString token = notif->xdgActivationToken(); !token.isEmpty()) {
                    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
                    env.insert(QStringLiteral("XDG_ACTIVATION_TOKEN"), token);
                    proc->setProcessEnvironment(env);
                }
                proc->start(defaultApp.section(QStringLiteral("."), 2, 2), QStringList(QStringLiteral("--stdin")));
                proc->write(text.toUtf8());
                proc->closeWriteChannel();
            } else {
                QTemporaryFile tmpFile;
                QString tmpFilename = QStringLiteral("kdeconnect-XXXXXX.txt");
                tmpFile.setFileTemplate(tmpFilename);
                tmpFile.setAutoRemove(false);
                if (!tmpFile.open()) {
                    qWarning() << "Couldn't open temp file:" << tmpFilename;
                    return;
                }
                tmpFile.write(text.toUtf8());
                tmpFile.close();

                const QString fileName = tmpFile.fileName();
                auto *job = new KIO::OpenUrlJob(QUrl::fromLocalFile(fileName), QStringLiteral("text/plain"));
                job->setStartupId(notif->xdgActivationToken().toUtf8());
                job->start();
                Q_EMIT shareReceived(fileName);
            }
        };

        KNotificationAction *textEditorAction = notif->addAction(i18nc("@action:button Edit text with default text editor", "Open in Text Editor"));
        connect(textEditorAction, &KNotificationAction::activated, this, openTextEditor);

        if (isWebUrl(url)) {
            KNotificationAction *openLinkAction = notif->addAction(i18nc("@action:button Open URL with default app", "Open Link"));
            connect(openLinkAction, &KNotificationAction::activated, this, [this, url, notif] {
                auto *job = new KIO::OpenUrlJob(url);
                job->setStartupId(notif->xdgActivationToken().toUtf8());
                job->start();
                Q_EMIT shareReceived(url.toString());
            });
        }
        notif->sendEvent();

    } else if (np.has(QStringLiteral("url"))) {
        QUrl url = QUrl::fromEncoded(np.get<QString>(QStringLiteral("url")).toUtf8());
        if (isWebUrl(url)) {
            auto *job = new KIO::OpenUrlJob(url);
            job->start();
        }
        Q_EMIT shareReceived(url.toString());
    } else {
        qCDebug(KDECONNECT_PLUGIN_SHARE) << "Error: Nothing attached!";
    }
}

void SharePlugin::finished(KJob *job, const qint64 dateCreated, const qint64 dateModified, const bool open)
{
    FileTransferJob *ftjob = qobject_cast<FileTransferJob *>(job);
    if (ftjob && !job->error()) {
        setDateCreated(ftjob->destination(), dateCreated);
        setDateModified(ftjob->destination(), dateModified);
        Q_EMIT shareReceived(ftjob->destination().toString());
        qCDebug(KDECONNECT_PLUGIN_SHARE) << "File transfer finished." << ftjob->destination();
        if (open) {
            QDesktopServices::openUrl(ftjob->destination());
        }
    } else {
        qCDebug(KDECONNECT_PLUGIN_SHARE) << "File transfer failed." << (ftjob ? ftjob->destination() : QUrl());
    }
}

void SharePlugin::openDestinationFolder()
{
    QDesktopServices::openUrl(destinationDir());
}

void SharePlugin::shareUrl(const QUrl &url, bool open)
{
    const QUrl payloadUrl = normalizedPayloadUrl(url);

    NetworkPacket packet(PACKET_TYPE_SHARE_REQUEST);
    if (payloadUrl.isLocalFile() && !payloadUrl.isRelative()) {
        const QUrl localUrl = normalizedLocalFile(payloadUrl);
        if (localUrl.isEmpty()) {
            Daemon::instance()->reportError(i18n("Could not share file"), i18n("%1 does not exist or is not a file", payloadUrl.toLocalFile()));
            return;
        }

        QSharedPointer<QFile> ioFile(new QFile(localUrl.toLocalFile()));
        QFileInfo info(*ioFile);
        if (!info.isReadable()) {
            Daemon::instance()->reportError(i18n("Could not share file"), i18n("Permission denied: %1", payloadUrl.toLocalFile()));
            return;
        }
        packet.setPayload(ioFile, ioFile->size());
        packet.set<QString>(QStringLiteral("filename"), localUrl.fileName());
        packet.set<qint64>(QStringLiteral("creationTime"), info.birthTime().toMSecsSinceEpoch());
        packet.set<qint64>(QStringLiteral("lastModified"), info.lastModified().toMSecsSinceEpoch());
        packet.set<bool>(QStringLiteral("open"), open);
    } else {
        if (!isShareablePayload(payloadUrl)) {
            Daemon::instance()->reportError(i18n("Could not share"), i18n("Invalid or unsupported payload"));
            return;
        }
        packet.set<QString>(QStringLiteral("url"), payloadUrl.toString(QUrl::FullyEncoded));
    }
    sendPacket(packet);
}

void SharePlugin::shareUrls(const QStringList &urls)
{
    QSet<QString> payloads;
    for (const QString &urlText : urls) {
        if (urlText.isEmpty()) {
            continue;
        }
        const QUrl url = normalizedPayloadUrl(QUrl(urlText, QUrl::StrictMode));

        const QString key = payloadKey(url);
        if (!payloads.contains(key)) {
            payloads.insert(key);
            shareUrl(url, false);
        }
    }
}

void SharePlugin::shareText(const QString &text)
{
    NetworkPacket packet(PACKET_TYPE_SHARE_REQUEST);
    packet.set<QString>(QStringLiteral("text"), text);
    sendPacket(packet);
}

QString SharePlugin::dbusPath() const
{
    return QLatin1String("/modules/kdeconnect/devices/%1/share").arg(device()->id());
}

#include "moc_shareplugin.cpp"
#include "shareplugin.moc"
