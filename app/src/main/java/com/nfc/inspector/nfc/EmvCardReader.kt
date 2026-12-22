package com.nfc.inspector.nfc

import android.nfc.tech.IsoDep
import com.nfc.inspector.nfc.HexUtils.formatBcdAmount
import com.nfc.inspector.nfc.HexUtils.formatIsoCurrencyCode
import com.nfc.inspector.nfc.HexUtils.hexToBytes
import com.nfc.inspector.nfc.HexUtils.maskPan
import com.nfc.inspector.nfc.HexUtils.toHex
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class EmvReadOutput(
    val emvInfo: EmvCardInfo?,
    val apduLog: List<ApduExchange>
)

object EmvCardReader {

    private val PPSE_AID = "325041592E5359532E4444463031".hexToBytes() // "2PAY.SYS.DDF01"
    private val PSE_AID = "315041592E5359532E4444463031".hexToBytes()  // "1PAY.SYS.DDF01"

    private val KNOWN_AIDS = listOf(
        "A0000005241010" to "RuPay / NCMC",
        "A0000005241020" to "RuPay Debit",
        "A0000000031010" to "Visa",
        "A0000000032010" to "Visa Electron",
        "A0000000041010" to "Mastercard",
        "A0000000043060" to "Maestro",
        "A00000002501" to "American Express",
        "A0000001523010" to "Discover",
        "A0000000651010" to "JCB",
        "A000000333010101" to "UnionPay"
    )

    private val BALANCE_TAGS = listOf(
        "9F79" to "Offline Available Balance",
        "9F5D" to "Available Offline Spending Amount",
        "9F50" to "Offline Accumulator Balance",
        "9F77" to "Offline Balance Limit"
    )

    fun read(isoDep: IsoDep): EmvReadOutput {
        val apduLog = mutableListOf<ApduExchange>()
        val notes = mutableListOf<String>()

        fun transceive(desc: String, command: ByteArray): Pair<ByteArray, String> {
            return try {
                val raw = isoDep.transceive(command)
                if (raw.size >= 2) {
                    val sw1 = raw[raw.size - 2].toInt() and 0xFF
                    val sw2 = raw[raw.size - 1].toInt() and 0xFF
                    val sw = "%02X%02X".format(sw1, sw2)
                    val body = raw.copyOfRange(0, raw.size - 2)
                    apduLog.add(
                        ApduExchange(
                            description = desc,
                            commandHex = command.toHex(),
                            responseHex = if (body.isEmpty()) "—" else body.toHex(),
                            statusWord = sw,
                            statusMeaning = describeSw(sw)
                        )
                    )
                    body to sw
                } else {
                    apduLog.add(
                        ApduExchange(desc, command.toHex(), raw.toHex(), "??", "Unexpected short response")
                    )
                    ByteArray(0) to "??"
                }
            } catch (e: IOException) {
                apduLog.add(
                    ApduExchange(desc, command.toHex(), "ERROR", "IO", e.message ?: "Card moved / IO error")
                )
                ByteArray(0) to "IO"
            }
        }

        val apps = mutableListOf<EmvApplicationInfo>()

        // 1. SELECT PPSE
        val (ppseBody, ppseSw) = transceive("SELECT PPSE (2PAY.SYS.DDF01)", buildSelectApdu(PPSE_AID))
        if (ppseSw == "9000" && ppseBody.isNotEmpty()) {
            val ppseNodes = BerTlvParser.parse(ppseBody)
            val appTemplates = BerTlvParser.findAll(ppseNodes, "61")
            for (tpl in appTemplates) {
                val tags = BerTlvParser.flatten(tpl.children)
                val aid = tags["4F"]?.toHex("") ?: continue
                val label = tags["50"]?.toString(Charsets.US_ASCII)?.trim() ?: ""
                val pref = tags["9F12"]?.toString(Charsets.US_ASCII)?.trim() ?: ""
                val priority = tags["87"]?.toHex("") ?: ""
                apps.add(EmvApplicationInfo(aid = aid, label = label, preferredName = pref, priority = priority))
            }
        } else {
            // Try PSE fallback
            val (pseBody, pseSw) = transceive("SELECT PSE (1PAY.SYS.DDF01)", buildSelectApdu(PSE_AID))
            if (pseSw == "9000" && pseBody.isNotEmpty()) {
                val pseTags = BerTlvParser.flatten(BerTlvParser.parse(pseBody))
                val sfi = pseTags["88"]?.firstOrNull()?.toInt()?.and(0xFF)
                if (sfi != null) {
                    val (recBody, recSw) = transceive("READ RECORD (PSE SFI $sfi #1)", buildReadRecordApdu(sfi, 1))
                    if (recSw == "9000" && recBody.isNotEmpty()) {
                        val recNodes = BerTlvParser.parse(recBody)
                        BerTlvParser.findAll(recNodes, "61").forEach { tpl ->
                            val tags = BerTlvParser.flatten(tpl.children)
                            val aid = tags["4F"]?.toHex("") ?: return@forEach
                            val label = tags["50"]?.toString(Charsets.US_ASCII)?.trim() ?: ""
                            apps.add(EmvApplicationInfo(aid = aid, label = label))
                        }
                    }
                }
            }
        }

        // If PPSE/PSE didn't list apps, try known AIDs gently
        var selectedAidBody: ByteArray = ByteArray(0)
        var selectedApp: EmvApplicationInfo? = null

        if (apps.isNotEmpty()) {
            selectedApp = apps.first()
            val (body, sw) = transceive(
                "SELECT AID ${selectedApp.aid}",
                buildSelectApdu(selectedApp.aid.hexToBytes())
            )
            if (sw == "9000") {
                selectedAidBody = body
            }
        } else {
            for ((aidHex, schemeName) in KNOWN_AIDS) {
                val (body, sw) = transceive("Probe AID $schemeName", buildSelectApdu(aidHex.hexToBytes()))
                if (sw == "9000" && body.isNotEmpty()) {
                    val tags = BerTlvParser.flatten(BerTlvParser.parse(body))
                    val label = tags["50"]?.toString(Charsets.US_ASCII)?.trim().orEmpty()
                    val pref = tags["9F12"]?.toString(Charsets.US_ASCII)?.trim().orEmpty()
                    val found = EmvApplicationInfo(aid = aidHex, label = label.ifBlank { schemeName }, preferredName = pref)
                    apps.add(found)
                    selectedApp = found
                    selectedAidBody = body
                    break
                }
                if (sw == "IO") break
            }
        }

        if (selectedApp == null) {
            return EmvReadOutput(emvInfo = null, apduLog = apduLog)
        }

        val collectedTags = LinkedHashMap<String, ByteArray>()
        if (selectedAidBody.isNotEmpty()) {
            collectedTags.putAll(BerTlvParser.flatten(BerTlvParser.parse(selectedAidBody)))
        }

        // 2. GET PROCESSING OPTIONS (safe read-only PDOL data)
        val pdolBytes = collectedTags["9F38"]
        val pdolData = buildPdolData(pdolBytes)
        val gpoDataField = byteArrayOf(0x83.toByte(), pdolData.size.toByte()) + pdolData
        val gpoApdu = byteArrayOf(
            0x80.toByte(), 0xA8.toByte(), 0x00, 0x00,
            gpoDataField.size.toByte()
        ) + gpoDataField + byteArrayOf(0x00)

        val (gpoBody, gpoSw) = transceive("GET PROCESSING OPTIONS", gpoApdu)
        if (gpoSw == "9000" && gpoBody.isNotEmpty()) {
            val gpoNodes = BerTlvParser.parse(gpoBody)
            val gpoTags = BerTlvParser.flatten(gpoNodes)
            gpoTags.forEach { (k, v) -> if (!collectedTags.containsKey(k)) collectedTags[k] = v }

            // Parse Format 1 (tag 80: 2 bytes AIP + rest AFL)
            val format1 = gpoTags["80"]
            if (format1 != null && format1.size >= 6) {
                val afl = format1.copyOfRange(2, format1.size)
                collectedTags["94"] = afl
            }
        }

        // 3. Read AFL records (capped at 12 reads for speed and safety)
        val aflBytes = collectedTags["94"]
        if (aflBytes != null && aflBytes.size >= 4) {
            var reads = 0
            var i = 0
            while (i + 3 < aflBytes.size && reads < 12) {
                val sfi = (aflBytes[i].toInt() and 0xFF) ushr 3
                val firstRec = aflBytes[i + 1].toInt() and 0xFF
                val lastRec = aflBytes[i + 2].toInt() and 0xFF
                for (rec in firstRec..lastRec) {
                    if (reads >= 12) break
                    val (recBody, recSw) = transceive(
                        "READ RECORD (SFI $sfi #$rec)",
                        buildReadRecordApdu(sfi, rec)
                    )
                    reads++
                    if (recSw == "9000" && recBody.isNotEmpty()) {
                        val recTags = BerTlvParser.flatten(BerTlvParser.parse(recBody))
                        recTags.forEach { (k, v) -> if (!collectedTags.containsKey(k)) collectedTags[k] = v }
                    }
                    if (recSw == "IO") break
                }
                i += 4
            }
        }

        // 4. Query standard read-only GET DATA tags for offline balance & counters
        val balances = mutableListOf<EmvBalanceItem>()
        val currencyCode = collectedTags["5F2A"]?.toHex("") ?: collectedTags["9F51"]?.toHex("") ?: ""

        for ((tagHex, label) in BALANCE_TAGS) {
            val tagBytes = tagHex.hexToBytes()
            val (body, sw) = transceive(
                "GET DATA $tagHex ($label)",
                byteArrayOf(0x80.toByte(), 0xCA.toByte(), tagBytes[0], tagBytes[1], 0x00)
            )
            if (sw == "9000" && body.isNotEmpty()) {
                val inner = BerTlvParser.flatten(BerTlvParser.parse(body))
                val value = inner[tagHex] ?: body
                if (value.isNotEmpty()) {
                    balances.add(
                        EmvBalanceItem(
                            label = label,
                            amount = formatBcdAmount(value, currencyCode),
                            tag = tagHex
                        )
                    )
                }
            }
            if (sw == "IO") break
        }

        val atcHex = queryCounter("9F36", "ATC", ::transceive)
        val pinTryHex = queryCounter("9F17", "PIN Try Counter", ::transceive)

        // 5. Attempt to read offline transaction log if card advertises Log Entry (9F4D)
        val transactions = mutableListOf<EmvTransactionEntry>()
        val logEntry = collectedTags["9F4D"]
        if (logEntry != null && logEntry.size >= 2) {
            val logSfi = logEntry[0].toInt() and 0xFF
            val logMaxRecords = (logEntry[1].toInt() and 0xFF).coerceAtMost(20)

            val (fmtBody, fmtSw) = transceive(
                "GET DATA 9F4F (Log Format)",
                byteArrayOf(0x80.toByte(), 0xCA.toByte(), 0x9F.toByte(), 0x4F, 0x00)
            )
            val logFormatBytes = if (fmtSw == "9000" && fmtBody.isNotEmpty()) {
                val parsed = BerTlvParser.flatten(BerTlvParser.parse(fmtBody))
                parsed["9F4F"] ?: fmtBody
            } else {
                null
            }
            val dol = logFormatBytes?.let { BerTlvParser.parseDol(it) }.orEmpty()

            for (rec in 1..logMaxRecords) {
                val (logBody, logSw) = transceive(
                    "READ LOG RECORD (SFI $logSfi #$rec)",
                    buildReadRecordApdu(logSfi, rec)
                )
                if (logSw != "9000" || logBody.isEmpty()) break
                transactions.add(parseLogRecord(logBody, dol, currencyCode))
            }
        }

        // Extract card metadata
        val rawPan = collectedTags["5A"]?.toHex("")?.trimEnd('F', 'f')
            ?: collectedTags["57"]?.toHex("")?.substringBefore('D')?.substringBefore('d')
        val maskedPan = rawPan?.takeIf { it.length >= 8 }?.let { maskPan(it) }

        val expiryRaw = collectedTags["5F24"]?.toHex("")
            ?: collectedTags["57"]?.toHex("")?.let { t2 ->
                val sep = t2.indexOfFirst { it == 'D' || it == 'd' }
                if (sep >= 0 && sep + 5 <= t2.length) t2.substring(sep + 1, sep + 5) else null
            }
        val expiryFormatted = expiryRaw?.let {
            if (it.length >= 4) "${it.substring(2, 4)}/${it.substring(0, 2)}" else it
        }

        val cardholder = collectedTags["5F20"]?.toString(Charsets.US_ASCII)?.trim()?.takeIf {
            it.isNotBlank() && it != "/"
        }

        val primaryLabel = selectedApp.preferredName.ifBlank { selectedApp.label }
        val scheme = detectScheme(selectedApp.aid, primaryLabel)

        if (balances.isEmpty()) {
            notes.add("No unauthenticated offline balance was exposed by this card. Bank/credit cards store account balances on the issuer's server, and some transit cards require issuer keys.")
        }
        if (transactions.isEmpty() && logEntry == null) {
            notes.add("This card does not advertise an offline transaction log (tag 9F4D).")
        }

        return EmvReadOutput(
            emvInfo = EmvCardInfo(
                detectedScheme = scheme,
                applications = apps,
                primaryLabel = primaryLabel,
                maskedPan = maskedPan,
                expiryDate = expiryFormatted,
                cardholderName = cardholder,
                balances = balances,
                atc = atcHex?.toIntOrNull(16)?.toString(),
                pinTryCounter = pinTryHex?.toIntOrNull(16)?.toString(),
                transactions = transactions,
                notes = notes
            ),
            apduLog = apduLog
        )
    }

    private fun queryCounter(
        tagHex: String,
        label: String,
        transceive: (String, ByteArray) -> Pair<ByteArray, String>
    ): String? {
        val tagBytes = tagHex.hexToBytes()
        val (body, sw) = transceive(
            "GET DATA $tagHex ($label)",
            byteArrayOf(0x80.toByte(), 0xCA.toByte(), tagBytes[0], tagBytes[1], 0x00)
        )
        if (sw == "9000" && body.isNotEmpty()) {
            val inner = BerTlvParser.flatten(BerTlvParser.parse(body))
            return (inner[tagHex] ?: body).toHex("")
        }
        return null
    }

    private fun parseLogRecord(
        recordBytes: ByteArray,
        dol: List<Pair<String, Int>>,
        fallbackCurrency: String
    ): EmvTransactionEntry {
        val fields = mutableMapOf<String, ByteArray>()
        var offset = 0
        for ((tag, len) in dol) {
            if (offset + len > recordBytes.size) break
            fields[tag.uppercase()] = recordBytes.copyOfRange(offset, offset + len)
            offset += len
        }

        val dateRaw = fields["9A"]?.toHex("") ?: ""
        val dateStr = if (dateRaw.length == 6) {
            "20${dateRaw.substring(0, 2)}-${dateRaw.substring(2, 4)}-${dateRaw.substring(4, 6)}"
        } else {
            dateRaw.ifBlank { "—" }
        }

        val timeRaw = fields["9F21"]?.toHex("") ?: ""
        val timeStr = if (timeRaw.length == 6) {
            "${timeRaw.substring(0, 2)}:${timeRaw.substring(2, 4)}:${timeRaw.substring(4, 6)}"
        } else {
            timeRaw.ifBlank { "" }
        }

        val currencyHex = fields["5F2A"]?.toHex("") ?: fallbackCurrency
        val currencyLabel = formatIsoCurrencyCode(currencyHex)
        val amountBytes = fields["9F02"] ?: fields["9F03"]
        val amountStr = amountBytes?.let { formatBcdAmount(it, currencyHex) } ?: "—"

        val txnType = when (fields["9C"]?.toHex("")) {
            "00" -> "Purchase"
            "01" -> "Cash Withdrawal"
            "09" -> "Purchase w/ Cashback"
            "20" -> "Refund"
            "31" -> "Balance Inquiry"
            null -> "Transaction"
            else -> "Type ${fields["9C"]?.toHex("")}"
        }

        return EmvTransactionEntry(
            date = dateStr,
            time = timeStr,
            amount = amountStr,
            currency = currencyLabel,
            txnType = txnType,
            rawHex = recordBytes.toHex()
        )
    }

    private fun buildPdolData(pdolBytes: ByteArray?): ByteArray {
        if (pdolBytes == null || pdolBytes.isEmpty()) return ByteArray(0)
        val entries = BerTlvParser.parseDol(pdolBytes)
        val today = SimpleDateFormat("yyMMdd", Locale.US).format(Date())
        val out = mutableListOf<Byte>()

        for ((tag, len) in entries) {
            val value = when (tag.uppercase()) {
                "9F66" -> byteArrayOf(0x36, 0x00, 0x00, 0x00) // TTQ: contactless EMV read-only
                "9F1A" -> byteArrayOf(0x03, 0x56)             // Country code: India (0356)
                "5F2A" -> byteArrayOf(0x03, 0x56)             // Currency code: INR (0356)
                "9A" -> today.hexToBytes()                    // Transaction date
                "9F37" -> byteArrayOf(0x11, 0x22, 0x33, 0x44) // Unpredictable number
                "9C" -> byteArrayOf(0x00)                     // Transaction type: purchase
                else -> ByteArray(len)
            }
            val padded = if (value.size == len) {
                value
            } else if (value.size > len) {
                value.copyOfRange(0, len)
            } else {
                ByteArray(len - value.size) + value
            }
            out.addAll(padded.toList())
        }
        return out.toByteArray()
    }

    private fun buildSelectApdu(aid: ByteArray): ByteArray {
        return byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid + byteArrayOf(0x00)
    }

    private fun buildReadRecordApdu(sfi: Int, recordNumber: Int): ByteArray {
        val p2 = ((sfi shl 3) or 0x04).toByte()
        return byteArrayOf(0x00, 0xB2.toByte(), recordNumber.toByte(), p2, 0x00)
    }

    private fun detectScheme(aid: String, label: String): String {
        val upperAid = aid.uppercase()
        val upperLabel = label.uppercase()
        return when {
            upperAid.startsWith("A000000524") || upperLabel.contains("RUPAY") || upperLabel.contains("NCMC") -> "RuPay / NCMC"
            upperAid.startsWith("A000000003") || upperLabel.contains("VISA") -> "Visa"
            upperAid.startsWith("A000000004") || upperLabel.contains("MASTER") || upperLabel.contains("MAESTRO") -> "Mastercard"
            upperAid.startsWith("A000000025") || upperLabel.contains("AMEX") -> "American Express"
            upperAid.startsWith("A000000152") || upperLabel.contains("DISCOVER") -> "Discover"
            upperAid.startsWith("A000000065") || upperLabel.contains("JCB") -> "JCB"
            upperAid.startsWith("A000000333") || upperLabel.contains("UNION") -> "UnionPay"
            else -> if (label.isNotBlank()) label else "EMV / Smart Card"
        }
    }

    private fun describeSw(sw: String): String = when (sw.uppercase()) {
        "9000" -> "OK"
        "6A82" -> "File / application not found"
        "6A83" -> "Record not found"
        "6A88" -> "Referenced data not found"
        "6982" -> "Security status not satisfied"
        "6985" -> "Conditions of use not satisfied"
        "6D00" -> "Instruction not supported"
        "6E00" -> "Class not supported"
        "6700" -> "Wrong length"
        else -> if (sw.startsWith("61")) "More bytes available" else "Status $sw"
    }
}
