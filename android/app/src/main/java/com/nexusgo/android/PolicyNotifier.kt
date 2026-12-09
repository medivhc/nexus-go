package com.nexusgo.android

import android.content.Context
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/**
 * Policy-arrival notifications (R153): when the daemon pushes a
 * newer policy version, the app posts one notification per version
 * and the status screen shows the new version. Old versions never
 * re-notify — MainActivity tracks the last seen version.
 */
object PolicyNotifier {

    fun notifyPolicy(context: Context, version: Long) {
        val notification = NotificationCompat.Builder(context, NexusApp.CHANNEL_POLICY)
            .setContentTitle(context.getString(R.string.policy_notify_title, version))
            .setContentText(context.getString(R.string.policy_notify_body, version))
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setAutoCancel(true)
            .build()
        runCatching {
            NotificationManagerCompat.from(context).notify(version.toInt(), notification)
        }
    }
}
