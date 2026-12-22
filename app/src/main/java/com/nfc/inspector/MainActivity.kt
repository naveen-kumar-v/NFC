package com.nfc.inspector

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.lifecycleScope
import com.nfc.inspector.data.ScanHistoryStore
import com.nfc.inspector.nfc.NfcScanResult
import com.nfc.inspector.nfc.NfcTagReader
import com.nfc.inspector.ui.NfcHardwareState
import com.nfc.inspector.ui.NfcInspectorApp
import com.nfc.inspector.ui.theme.NfcInspectorTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity(), NfcAdapter.ReaderCallback {

    private var nfcAdapter: NfcAdapter? = null
    private lateinit var historyStore: ScanHistoryStore

    private val nfcState = mutableStateOf(NfcHardwareState.UNAVAILABLE)
    private val isReading = mutableStateOf(false)
    private val selectedScan = mutableStateOf<NfcScanResult?>(null)
    private val history = mutableStateListOf<NfcScanResult>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        nfcAdapter = NfcAdapter.getDefaultAdapter(this)
        historyStore = ScanHistoryStore(this)
        history.addAll(historyStore.loadAll())
        refreshNfcState()

        setContent {
            NfcInspectorTheme {
                NfcInspectorApp(
                    nfcState = nfcState.value,
                    isReading = isReading.value,
                    selectedScan = selectedScan.value,
                    history = history,
                    onSelectScan = { selectedScan.value = it },
                    onOpenNfcSettings = { openNfcSettings() },
                    onCopyReport = { copyReport(it) },
                    onShareReport = { shareReport(it) },
                    onDeleteScan = { id ->
                        history.removeAll { it.id == id }
                        historyStore.saveAll(history)
                    },
                    onClearHistory = {
                        history.clear()
                        historyStore.saveAll(emptyList())
                    }
                )
            }
        }

        handleIntentTag(intent)
    }

    override fun onResume() {
        super.onResume()
        refreshNfcState()
        enableReaderMode()
    }

    override fun onPause() {
        super.onPause()
        disableReaderMode()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntentTag(intent)
    }

    override fun onTagDiscovered(tag: Tag) {
        processTag(tag)
    }

    private fun refreshNfcState() {
        val adapter = nfcAdapter
        nfcState.value = when {
            adapter == null -> NfcHardwareState.UNAVAILABLE
            !adapter.isEnabled -> NfcHardwareState.DISABLED
            else -> NfcHardwareState.READY
        }
    }

    private fun enableReaderMode() {
        val adapter = nfcAdapter ?: return
        if (!adapter.isEnabled) return
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_NFC_F or
            NfcAdapter.FLAG_READER_NFC_V or
            NfcAdapter.FLAG_READER_NFC_BARCODE
        adapter.enableReaderMode(this, this, flags, null)
    }

    private fun disableReaderMode() {
        try {
            nfcAdapter?.disableReaderMode(this)
        } catch (_: Exception) {
        }
    }

    private fun handleIntentTag(intent: Intent?) {
        if (intent == null) return
        val action = intent.action ?: return
        if (
            action == NfcAdapter.ACTION_TAG_DISCOVERED ||
            action == NfcAdapter.ACTION_TECH_DISCOVERED ||
            action == NfcAdapter.ACTION_NDEF_DISCOVERED
        ) {
            val tag: Tag? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(NfcAdapter.EXTRA_TAG, Tag::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
            }
            tag?.let { processTag(it) }
        }
    }

    private fun processTag(tag: Tag) {
        lifecycleScope.launch {
            isReading.value = true
            vibrateShort()
            val result = withContext(Dispatchers.IO) {
                NfcTagReader.readTag(tag)
            }
            isReading.value = false
            history.add(0, result)
            if (history.size > 50) {
                history.removeAt(history.lastIndex)
            }
            historyStore.saveAll(history)
            selectedScan.value = result
        }
    }

    private fun vibrateShort() {
        try {
            val vibrator = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val vm = getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as VibratorManager
                vm.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                getSystemService(Context.VIBRATOR_SERVICE) as Vibrator
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                vibrator.vibrate(VibrationEffect.createOneShot(45, VibrationEffect.DEFAULT_AMPLITUDE))
            } else {
                @Suppress("DEPRECATION")
                vibrator.vibrate(45)
            }
        } catch (_: Exception) {
        }
    }

    private fun openNfcSettings() {
        try {
            startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
        } catch (_: Exception) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    private fun copyReport(scan: NfcScanResult) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("NFC Report", scan.toShareableReport()))
        Toast.makeText(this, "Report copied to clipboard", Toast.LENGTH_SHORT).show()
    }

    private fun shareReport(scan: NfcScanResult) {
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "NFC Scan: ${scan.title}")
            putExtra(Intent.EXTRA_TEXT, scan.toShareableReport())
        }
        startActivity(Intent.createChooser(sendIntent, "Share NFC report"))
    }
}
