package com.nexusgo.android

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.nexusgo.android.databinding.ActivityKeepAliveBinding

/**
 * Keep-alive screen (DESIGN S4, R143): battery-optimization
 * status, the guide steps from the Go adapter, and the button
 * that fires the exemption intent.
 */
class KeepAliveActivity : AppCompatActivity() {

    private lateinit var binding: ActivityKeepAliveBinding
    private val node get() = NodeHolder.node

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityKeepAliveBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.stepsText.text = node.batteryOptimizationSteps()
        binding.btnAllowBackground.setOnClickListener {
            startActivity(BatteryOpt.requestIntent(this))
        }
        binding.btnRefresh.setOnClickListener { refresh() }
        refresh()
    }

    private fun refresh() {
        val ignored = BatteryOpt.isIgnoring(this)
        node.setBatteryOptimizationIgnored(ignored)
        binding.keepAliveStatus.text = getString(
            if (ignored) R.string.battery_ignored else R.string.battery_not_ignored,
        ) + "\n" + getString(
            R.string.keep_alive_intervals,
            node.keepAliveForegroundIntervalSec(),
            node.keepAliveWorkIntervalMin(),
        )
    }
}
