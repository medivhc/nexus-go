package com.nexusgo.android

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat

/**
 * The VPN entry point (R147).
 *
 * Lifecycle: [VpnService.prepare] (MainActivity) → startService →
 * [Builder.establish] → foreground service with a persistent
 * notification → [Node.onTransportUp]. On revoke or transport
 * loss the service reports [Node.onTransportDown] and re-establishes
 * after [Node.reconnectDelayMs] — the backoff lives in Go, the
 * timer lives here.
 *
 * Honest boundary (see README.md): this service establishes the
 * interface and routes the mesh range, but there is no packet pump
 * yet — the file descriptor is held, not read. Routing is
 * therefore limited to 10.144.144.0/24 (the mesh); no 0.0.0.0/0
 * catch-all, so nothing is black-holed. The interface address is
 * a placeholder (10.144.144.200/24) until the daemon hands the
 * node its real mesh IP; the packet pump lands with the core
 * packet interface.
 */
class NexusVpnService : VpnService() {

    private val node get() = NodeHolder.node
    private var tun: ParcelFileDescriptor? = null
    private val handler = Handler(Looper.getMainLooper())

    private val reconnecter = Runnable {
        if (node.stateName() != "off") {
            establish()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        node.start()
        establish()
        return START_STICKY
    }

    private fun establish() {
        try {
            val builder = Builder()
                .setSession(getString(R.string.vpn_session))
                .addAddress("10.144.144.200", 24) // placeholder, see class doc
                .addRoute("10.144.144.0", 24)
                .addDnsServer("10.144.144.53")
            val fd = builder.establish() ?: run {
                node.onTransportDown()
                scheduleReconnect()
                return
            }
            tun?.close()
            tun = fd
            node.setDNSServer("10.144.144.53:53")
            startForegroundNotification()
            // The interface is up; the QUIC transport callback that
            // proves the path will replace this call once the daemon
            // core runs in-process. Until then the probe (R155) is
            // what distinguishes Connected from Degraded.
            node.onTransportUp()
        } catch (e: Exception) {
            node.onTransportDown()
            scheduleReconnect()
        }
    }

    private fun scheduleReconnect() {
        handler.removeCallbacks(reconnecter)
        handler.postDelayed(reconnecter, node.reconnectDelayMs())
    }

    private fun startForegroundNotification() {
        val notification = NotificationCompat.Builder(this, NexusApp.CHANNEL_VPN)
            .setContentTitle(getString(R.string.vpn_running))
            .setContentText(node.summary())
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            @Suppress("DEPRECATION")
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    override fun onRevoke() {
        node.onTransportDown()
        scheduleReconnect()
        super.onRevoke()
    }

    override fun onDestroy() {
        handler.removeCallbacks(reconnecter)
        runCatching { tun?.close() }
        tun = null
        super.onDestroy()
    }

    companion object {
        private const val NOTIFICATION_ID = 1
    }
}
