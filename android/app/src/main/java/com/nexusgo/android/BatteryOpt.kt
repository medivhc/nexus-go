package com.nexusgo.android

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings

/**
 * Battery-optimization guidance (R143).
 *
 * The Go side owns the guide text and intervals (Node), the
 * Kotlin side owns the Android APIs: whether the OS currently
 * ignores battery optimization for Nexus, and the intent that
 * asks the user to grant the exemption.
 */
object BatteryOpt {

    /** True when the OS will not kill Nexus for battery saving. */
    fun isIgnoring(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    /** The stock-Android intent asking for the exemption. */
    fun requestIntent(context: Context): Intent {
        return Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:${context.packageName}")
        }
    }
}
