package com.nexusgo.android

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.nexusgo.android.databinding.ActivityMainBinding

/**
 * Status screen (DESIGN S2): real VPN state, policy version,
 * probe RTT, power mode, one-key stop.
 *
 * The state word comes from Node.stateName() — computed from
 * transport callbacks plus DNS probes (R147) — never from the
 * position of any switch on this screen.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private val node get() = NodeHolder.node
    private val handler = Handler(Looper.getMainLooper())
    private var lastSeenPolicyVersion: Long = 0
    /** Last probe result text, set by the probe thread. The 2s
     * refresher must not clobber it — an earlier version overwrote
     * every probe result with "尚未探测" within one refresh tick
     * (caught by the emulator check). */
    private var lastProbeText: String? = null

    private val refresher = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        lastSeenPolicyVersion = node.policyVersion()

        binding.btnStart.setOnClickListener {
            val intent = VpnService.prepare(this)
            if (intent != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQUEST_VPN_PERMISSION)
            } else {
                startVpn()
            }
        }
        binding.btnStop.setOnClickListener {
            // R104 one-key stop: clears reconnect state in Go; the
            // service stops and nothing auto-restarts it.
            Toast.makeText(this, node.stop(), Toast.LENGTH_SHORT).show()
            stopService(Intent(this, NexusVpnService::class.java))
            refresh()
        }
        binding.powerGroup.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.powerPerformance -> 1L // PowerPerformance
                R.id.powerSaver -> 2L // PowerSaver
                else -> 0L // PowerBalanced
            }
            node.setPowerMode(mode).takeIf { it.isNotEmpty() }?.let { err ->
                Toast.makeText(this, err, Toast.LENGTH_SHORT).show()
            }
            refresh()
        }
        binding.btnProbe.setOnClickListener {
            binding.probeLine.text = getString(R.string.probe_running)
            lastProbeText = getString(R.string.probe_running)
            Thread {
                // R155: probe through the configured VPN DNS server;
                // success feeds RecordProbe and can lift Degraded to
                // Connected. Runs off the UI thread (5s timeout).
                val result = try {
                    node.probeDNS("example.com")
                } catch (e: Exception) {
                    getString(R.string.probe_failed, e.message ?: "")
                }
                runOnUiThread {
                    lastProbeText = result
                    binding.probeLine.text = result
                    refresh()
                }
            }.start()
        }
        binding.btnJoin.setOnClickListener {
            startActivity(Intent(this, JoinActivity::class.java))
        }
        binding.btnAppExit.setOnClickListener {
            startActivity(Intent(this, AppExitActivity::class.java))
        }
        binding.btnKeepAlive.setOnClickListener {
            startActivity(Intent(this, KeepAliveActivity::class.java))
        }
    }

    @Deprecated("Use Activity Result API in a later pass")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN_PERMISSION && resultCode == RESULT_OK) {
            startVpn()
        }
    }

    private fun startVpn() {
        startService(Intent(this, NexusVpnService::class.java))
        refresh()
    }

    override fun onResume() {
        super.onResume()
        handler.post(refresher)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(refresher)
    }

    private fun refresh() {
        val state = node.stateName()
        binding.statusWord.text = when (state) {
            "connected" -> getString(R.string.state_connected)
            "connecting" -> getString(R.string.state_connecting)
            "degraded" -> getString(R.string.state_degraded)
            "reconnecting" -> getString(R.string.state_reconnecting)
            else -> getString(R.string.state_off)
        }
        binding.statusSub.text = node.summary()
        // The probe line shows the last explicit probe result when
        // one exists; otherwise the last recorded RTT, if any.
        binding.probeLine.text = lastProbeText ?: run {
            val rtt = node.lastProbeRTTMs()
            if (rtt >= 0) getString(R.string.probe_last, rtt) else getString(R.string.probe_none)
        }
        binding.policyLine.text = getString(
            R.string.policy_line,
            node.policyVersion(),
            node.policyRuleCount(),
        )
        when (node.powerMode()) {
            1L -> binding.powerGroup.check(R.id.powerPerformance)
            2L -> binding.powerGroup.check(R.id.powerSaver)
            else -> binding.powerGroup.check(R.id.powerBalanced)
        }
        // R153: a newer policy version than the one last seen raises
        // a notification the moment it lands.
        if (node.policyVersion() > lastSeenPolicyVersion) {
            PolicyNotifier.notifyPolicy(this, node.policyVersion())
            lastSeenPolicyVersion = node.policyVersion()
        }
    }

    companion object {
        private const val REQUEST_VPN_PERMISSION = 1
    }
}
