package com.nexusgo.android

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import mobile.Mobile
import mobile.Node
import java.util.concurrent.TimeUnit

/**
 * Application: owns the single [Node] for the process lifetime.
 *
 * The Node is the only Go object the UI talks to. It is created
 * once here (via the gomobile binding) and shared through
 * [NodeHolder] — activities and the VpnService never create a
 * second one, so power mode, VPN state and policy version stay
 * consistent across screens.
 */
class NexusApp : Application() {

    override fun onCreate() {
        super.onCreate()
        NodeHolder.node = Mobile.newNode()
        // Restore per-app exit rules (R112) from the app files dir.
        NodeHolder.node.loadAppExits(filesDir.absolutePath)
        createNotificationChannels()
        scheduleKeepAlive()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_VPN,
                getString(R.string.channel_vpn),
                NotificationManager.IMPORTANCE_LOW,
            ).apply { description = getString(R.string.channel_vpn_desc) },
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_POLICY,
                getString(R.string.channel_policy),
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply { description = getString(R.string.channel_policy_desc) },
        )
    }

    /** R143: WorkManager patrol every 15 minutes (platform minimum). */
    private fun scheduleKeepAlive() {
        val request = PeriodicWorkRequestBuilder<KeepAliveWorker>(
            NodeHolder.node.keepAliveWorkIntervalMin(),
            TimeUnit.MINUTES,
        ).build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            KEEP_ALIVE_WORK,
            ExistingPeriodicWorkPolicy.KEEP,
            request,
        )
    }

    companion object {
        const val CHANNEL_VPN = "nexus_vpn"
        const val CHANNEL_POLICY = "nexus_policy"
        const val KEEP_ALIVE_WORK = "nexus-keep-alive"
    }
}

/** Process-wide holder for the single Go Node. */
object NodeHolder {
    lateinit var node: Node
}
