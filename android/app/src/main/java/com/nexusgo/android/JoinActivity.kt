package com.nexusgo.android

import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.google.zxing.integration.android.IntentIntegrator
import com.nexusgo.android.databinding.ActivityJoinBinding
import mobile.Mobile

/**
 * Join screen (DESIGN S1, R79): type a join code or scan a QR
 * code. Format validation runs through the Go adapter
 * (Mobile.validateJoinCode) — the same 6+6 alphabet check the CLI
 * runs — so a mistyped code is caught before any network round-trip.
 *
 * Submitting the code to the daemon (the actual join) is a
 * follow-up: it needs the control-plane client for Android, which
 * does not exist yet. This screen validates, normalizes and stores
 * the code locally, and says so on screen instead of pretending
 * the join happened.
 */
class JoinActivity : AppCompatActivity() {

    private lateinit var binding: ActivityJoinBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityJoinBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.codeInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                validate()
            }
        })
        binding.btnJoin.setOnClickListener {
            val code = Mobile.normalizeJoinCode(binding.codeInput.text.toString())
            val err = Mobile.validateJoinCode(code)
            if (err.isNotEmpty()) {
                Toast.makeText(this, err, Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }
            // TODO(control-client): submit `code` to the daemon Join
            // RPC (same interface as `nexus join`). Until then the
            // code is stored locally and the screen says so.
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putString(KEY_JOIN_CODE, code).apply()
            binding.joinNote.text = getString(R.string.join_code_saved, code)
            Toast.makeText(this, R.string.join_code_ok, Toast.LENGTH_LONG).show()
        }
        binding.btnScan.setOnClickListener {
            IntentIntegrator(this)
                .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                .setPrompt(getString(R.string.scan_prompt))
                .setBeepEnabled(false)
                .initiateScan()
        }
        validate()
    }

    private fun validate() {
        val code = binding.codeInput.text.toString()
        val err = Mobile.validateJoinCode(code)
        binding.codeHint.text = err.ifEmpty { getString(R.string.join_code_valid) }
        binding.btnJoin.isEnabled = Mobile.joinCodeLooksComplete(code)
    }

    @Deprecated("IntentIntegrator uses onActivityResult")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val result = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (result != null && result.contents != null) {
            binding.codeInput.setText(result.contents)
            validate()
        } else {
            super.onActivityResult(requestCode, resultCode, data)
        }
    }

    companion object {
        const val PREFS = "nexus-join"
        const val KEY_JOIN_CODE = "join_code"
    }
}
