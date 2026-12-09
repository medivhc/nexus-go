package com.nexusgo.android

import android.content.Context
import androidx.work.Worker
import androidx.work.WorkerParameters

/**
 * Keep-alive patrol (R143): every 15 minutes WorkManager wakes
 * the app; if the VPN was started but the service died (OS kill,
 * crash), the worker restarts it. If the user one-key-stopped the
 * VPN (Node state "off"), the worker does nothing — a stop is a
 * decision, not a failure to repair.
 */
class KeepAliveWorker(appContext: Context, params: WorkerParameters) :
    Worker(appContext, params) {

    override fun doWork(): Result {
        val node = NodeHolder.node
        if (node.stateName() == "off") {
            return Result.success()
        }
        // The service is START_STICKY; re-issuing the start intent
        // is enough to bring it back if it died.
        val intent = android.content.Intent(applicationContext, NexusVpnService::class.java)
        applicationContext.startService(intent)
        return Result.success()
    }
}
