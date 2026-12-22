package com.nfc.inspector.nfc

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class KeyValueItem(
    val key: String,
    val value: String
)

data class NdefRecordInfo(
    val tnf: String,
    val type: String,
    val summary: String,
    val payloadText: String,
    val payloadHex: String
)

data class EmvApplicationInfo(
    val aid: String,
    val label: String,
    val preferredName: String = "",
    val priority: String = ""
)

data class EmvBalanceItem(
    val label: String,
    val amount: String,
    val tag: String
)

data class EmvTransactionEntry(
    val date: String,
    val time: String,
    val amount: String,
    val currency: String,
    val txnType: String,
    val rawHex: String,
    val balanceAfter: String? = null,
    val details: String? = null
)

data class EmvCardInfo(
    val detectedScheme: String,
    val applications: List<EmvApplicationInfo>,
    val primaryLabel: String,
    val maskedPan: String?,
    val expiryDate: String?,
    val cardholderName: String?,
    val balances: List<EmvBalanceItem>,
    val atc: String?,
    val pinTryCounter: String?,
    val transactions: List<EmvTransactionEntry>,
    val notes: List<String>,
    val effectiveDate: String? = null,
    val ncmcVersion: String? = null,
    val cardLanguage: String? = null,
    val extraDetails: List<KeyValueItem> = emptyList()
)

data class MemoryBlock(
    val label: String,
    val hex: String,
    val ascii: String,
    val isLocked: Boolean = false
)

data class ApduExchange(
    val description: String,
    val commandHex: String,
    val responseHex: String,
    val statusWord: String,
    val statusMeaning: String
)

data class NfcScanResult(
    val id: String,
    val timestampMs: Long,
    val uidHex: String,
    val title: String,
    val category: String,
    val primaryHighlight: String?,
    val techList: List<String>,
    val properties: List<KeyValueItem>,
    val ndefRecords: List<NdefRecordInfo>,
    val emvInfo: EmvCardInfo?,
    val memoryBlocks: List<MemoryBlock>,
    val apduLog: List<ApduExchange>,
    val warnings: List<String>,
    val detectedValues: List<KeyValueItem> = emptyList()
) {
    fun formattedTimestamp(): String {
        val sdf = SimpleDateFormat("dd MMM yyyy, HH:mm:ss", Locale.getDefault())
        return sdf.format(Date(timestampMs))
    }

    fun toShareableReport(): String = buildString {
        appendLine("=== NFC Card Inspector Report ===")
        appendLine("Title: $title")
        appendLine("Category: $category")
        appendLine("UID: $uidHex")
        appendLine("Scanned: ${formattedTimestamp()}")
        appendLine("Technologies: ${techList.joinToString(", ")}")
        if (!primaryHighlight.isNullOrBlank()) {
            appendLine("Highlight: $primaryHighlight")
        }

        emvInfo?.let { emv ->
            appendLine()
            appendLine("--- EMV / Smart Card ---")
            appendLine("Scheme: ${emv.detectedScheme}")
            if (emv.primaryLabel.isNotBlank()) appendLine("Label: ${emv.primaryLabel}")
            emv.maskedPan?.let { appendLine("PAN (masked): $it") }
            emv.expiryDate?.let { appendLine("Expiry: $it") }
            emv.effectiveDate?.let { appendLine("Effective Date: $it") }
            emv.cardholderName?.let { appendLine("Cardholder: $it") }
            emv.ncmcVersion?.let { appendLine("NCMC Version: $it") }
            emv.cardLanguage?.let { appendLine("Card Language: $it") }
            emv.atc?.let { appendLine("ATC: $it") }
            emv.pinTryCounter?.let { appendLine("PIN Try Counter: $it") }
            emv.extraDetails.forEach { appendLine("${it.key}: ${it.value}") }
            if (emv.balances.isNotEmpty()) {
                appendLine("Balances:")
                emv.balances.forEach { appendLine("  - ${it.label} (${it.tag}): ${it.amount}") }
            }
            if (emv.transactions.isNotEmpty()) {
                appendLine("Offline Transactions (${emv.transactions.size}):")
                emv.transactions.forEach { tx ->
                    val balPart = tx.balanceAfter?.let { " | Bal: $it" } ?: ""
                    val detailPart = tx.details?.let { " ($it)" } ?: ""
                    appendLine("  - ${tx.date} ${tx.time} | ${tx.amount} | ${tx.txnType}$balPart$detailPart")
                }
            }
            emv.notes.forEach { appendLine("Note: $it") }
        }

        if (detectedValues.isNotEmpty()) {
            appendLine()
            appendLine("--- Detected Values / Counters ---")
            detectedValues.forEach { appendLine("${it.key}: ${it.value}") }
        }

        if (ndefRecords.isNotEmpty()) {
            appendLine()
            appendLine("--- NDEF Records (${ndefRecords.size}) ---")
            ndefRecords.forEachIndexed { idx, rec ->
                appendLine("#${idx + 1} [${rec.tnf} / ${rec.type}] ${rec.summary}")
                if (rec.payloadText.isNotBlank()) appendLine("   Text: ${rec.payloadText}")
            }
        }

        if (properties.isNotEmpty()) {
            appendLine()
            appendLine("--- Tag Properties ---")
            properties.forEach { appendLine("${it.key}: ${it.value}") }
        }

        if (memoryBlocks.isNotEmpty()) {
            appendLine()
            appendLine("--- Memory Blocks (${memoryBlocks.size}) ---")
            memoryBlocks.forEach { b ->
                val state = if (b.isLocked) "[LOCKED]" else b.hex
                appendLine("${b.label}: $state  ${if (b.isLocked) "" else "| ${b.ascii}"}")
            }
        }

        if (warnings.isNotEmpty()) {
            appendLine()
            appendLine("--- Notes / Warnings ---")
            warnings.forEach { appendLine("* $it") }
        }
    }
}
