package com.nexusgo.android

import android.app.AlertDialog
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.nexusgo.android.databinding.ActivityAppExitBinding

/**
 * Per-app exit selection (DESIGN S3, R112).
 *
 * The list shows installed apps and the exit each one is pinned
 * to ("exit:<device>" via the Go adapter). Tapping an app opens
 * an editor: type the roster device name, save, or delete the
 * rule. Rules persist through Node.saveAppExits into the app
 * files dir and are reloaded at startup by NexusApp.
 *
 * Scope note: this screen owns the rules layer. Enforcing a
 * per-app exit in the data plane needs the packet pump plus
 * per-UID attribution (see README.md) and is not claimed here.
 */
class AppExitActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAppExitBinding
    private val node get() = NodeHolder.node

    private data class AppRow(val label: String, val pkg: String) {
        override fun toString(): String = label
    }

    private lateinit var rows: List<AppRow>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppExitBinding.inflate(layoutInflater)
        setContentView(binding.root)

        rows = packageManager.getInstalledApplications(0)
            .filter { it.flags and ApplicationInfo.FLAG_SYSTEM == 0 }
            .map { AppRow(packageManager.getApplicationLabel(it).toString(), it.packageName) }
            .sortedBy { it.label.lowercase() }

        val adapter = ArrayAdapter(
            this,
            android.R.layout.simple_list_item_1,
            rows.map { row -> "${row.label} — ${exitLabel(row.pkg)}" },
        )
        binding.appList.adapter = adapter
        binding.appList.setOnItemClickListener { _, _, position, _ ->
            editRule(rows[position])
        }

        binding.btnAddRule.setOnClickListener {
            val pkg = binding.pkgInput.text.toString().trim()
            val exit = binding.exitInput.text.toString().trim()
            if (pkg.isEmpty() || exit.isEmpty()) {
                Toast.makeText(this, R.string.app_exit_need_both, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            saveRule(pkg, exit)
        }
    }

    private fun exitLabel(pkg: String): String {
        val exit = node.appExitFor(pkg, "")
        return if (exit.isEmpty()) getString(R.string.app_exit_default) else exit
    }

    private fun editRule(row: AppRow) {
        val input = EditText(this).apply {
            hint = getString(R.string.app_exit_hint)
            setText(node.appExitFor(row.pkg, "").removePrefix("exit:"))
        }
        AlertDialog.Builder(this)
            .setTitle(row.label)
            .setMessage(getString(R.string.app_exit_edit_msg, row.pkg))
            .setView(input)
            .setPositiveButton(R.string.save) { _, _ ->
                val exit = input.text.toString().trim()
                if (exit.isEmpty()) {
                    deleteRule(row.pkg)
                } else {
                    saveRule(row.pkg, exit)
                }
            }
            .setNegativeButton(R.string.app_exit_delete) { _, _ -> deleteRule(row.pkg) }
            .setNeutralButton(android.R.string.cancel, null)
            .show()
    }

    private fun saveRule(pkg: String, exit: String) {
        val err = node.setAppExit(pkg, exit)
        if (err.isNotEmpty()) {
            Toast.makeText(this, err, Toast.LENGTH_LONG).show()
            return
        }
        persist()
        Toast.makeText(this, getString(R.string.app_exit_saved, pkg, exit), Toast.LENGTH_SHORT).show()
        recreate()
    }

    private fun deleteRule(pkg: String) {
        node.setAppExit(pkg, "")
        persist()
        Toast.makeText(this, getString(R.string.app_exit_deleted, pkg), Toast.LENGTH_SHORT).show()
        recreate()
    }

    private fun persist() {
        val err = node.saveAppExits(filesDir.absolutePath)
        if (err.isNotEmpty()) {
            Toast.makeText(this, err, Toast.LENGTH_LONG).show()
        }
    }
}
