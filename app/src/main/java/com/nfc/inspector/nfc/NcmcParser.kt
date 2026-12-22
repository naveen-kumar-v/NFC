package com.nfc.inspector.nfc

import com.nfc.inspector.nfc.HexUtils.hexToBytes
import com.nfc.inspector.nfc.HexUtils.toHex
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlin.math.round

/**
 * Helpers for reading read-only NCMC (National Common Mobility Card / RuPay qSPARC)
 * offline wallet balance (tag DF33) and 96-byte Common Service Area (CSA) transit logs.
 *
 * Protocol layout adapted from open-source MIT-licensed research:
 * https://github.com/w0qs1/NCMC_Reader_App (based on https://nkmason.dev/posts/reversing-ncmc-spec/)
 */
object NcmcParser {

    private const val CSA_LENGTH = 96
    private const val HISTORY_ENTRY_LENGTH = 17
    private val SERVICE_ID_MARKER = byteArrayOf(0xFF.toByte(), 0x01.toByte())

    private val LANG_MAP = mapOf(
        0 to "English",
        1 to "Hindi",
        2 to "Bengali",
        3 to "Marathi",
        4 to "Telugu",
        5 to "Tamil",
        6 to "Gujarati",
        7 to "Urdu",
        8 to "Kannada",
        9 to "Odia",
        10 to "Malayalam",
        11 to "Punjabi",
        12 to "Sanskrit",
        13 to "Assamese",
        14 to "Maithili",
        15 to "Santali",
        16 to "Kashmiri",
        17 to "Nepali",
        18 to "Sindhi",
        19 to "Dogri",
        20 to "Konkani",
        21 to "Manipuri",
        22 to "Bodo"
    )

    data class CsaValEvent(
        val minutes: Int,
        val acquirerId: Int,
        val operatorId: Int,
        val terminalId: Int,
        val status: String
    )

    data class CsaHistoryEvent(
        val minutes: Int,
        val seqNum: Int,
        val acquirerId: Int,
        val operatorId: Int,
        val terminalId: Int,
        val amountRs: Double,
        val balanceBeforeRs: Double,
        val status: String,
        val rawHex: String
    )

    data class CsaDecodeResult(
        val version: String,
        val language: String,
        val valEvent: CsaValEvent?,
        val historyEvents: List<CsaHistoryEvent>
    )

    /**
     * Builds the read-only RuPay/NCMC qSPARC GPO APDU (80 A8 00 00) that requests
     * service data (tag DF33) including the offline wallet balance.
     */
    fun buildNcmcGpoApdu(): ByteArray {
        val cal = Calendar.getInstance(TimeZone.getDefault())
        val yy = String.format(Locale.US, "%02d", cal.get(Calendar.YEAR) % 100)
        val mm = String.format(Locale.US, "%02d", cal.get(Calendar.MONTH) + 1)
        val dd = String.format(Locale.US, "%02d", cal.get(Calendar.DAY_OF_MONTH))
        val hh = String.format(Locale.US, "%02d", cal.get(Calendar.HOUR_OF_DAY))
        val min = String.format(Locale.US, "%02d", cal.get(Calendar.MINUTE))
        val ss = String.format(Locale.US, "%02d", cal.get(Calendar.SECOND))

        val dateBcd = "$yy$mm$dd".hexToBytes()
        val timeBcd = "$hh$min$ss".hexToBytes()
        val randomBytes = ByteArray(4)
        SecureRandom().nextBytes(randomBytes)

        val prefix = "FF80F00001004000000000084800020743".hexToBytes()
        val suffix = "FF013131323834353833".hexToBytes()

        val pdolData = prefix + dateBcd + timeBcd + randomBytes + suffix
        val cmdData = byteArrayOf(0x83.toByte(), pdolData.size.toByte()) + pdolData

        return byteArrayOf(
            0x80.toByte(), 0xA8.toByte(), 0x00, 0x00,
            cmdData.size.toByte()
        ) + cmdData + byteArrayOf(0x00)
    }

    /**
     * Parses offline wallet balance from RuPay NCMC tag DF33 (bytes 23..28, 6-byte BCD in paise).
     */
    fun parseDf33Balance(df33Value: ByteArray): Double? {
        if (df33Value.size < 29) return null
        val balHex = df33Value.copyOfRange(23, 29).toHex("")
        return runCatching {
            round((balHex.toLong() / 100.0) * 100.0) / 100.0
        }.getOrNull()
    }

    fun formatInr(amount: Double): String {
        return String.format(Locale.US, "₹%.2f", amount)
    }

    fun extractCsaBytes(recordData: ByteArray): ByteArray? {
        if (recordData.size < SERVICE_ID_MARKER.size + CSA_LENGTH) return null
        for (i in 0..recordData.size - SERVICE_ID_MARKER.size - CSA_LENGTH) {
            if (recordData[i] == SERVICE_ID_MARKER[0] && recordData[i + 1] == SERVICE_ID_MARKER[1]) {
                val start = i + SERVICE_ID_MARKER.size
                return recordData.copyOfRange(start, start + CSA_LENGTH)
            }
        }
        return null
    }

    fun decodeCsa(csaBytes: ByteArray): CsaDecodeResult? {
        if (csaBytes.size != CSA_LENGTH) return null

        val verByte = csaBytes[0].toInt() and 0xFF
        val versionStr = "${verByte ushr 4}.${verByte and 0x0F}"

        val langByte = csaBytes[1].toInt() and 0xFF
        val langCode = (langByte ushr 3) and 0x1F
        val language = LANG_MAP[langCode] ?: "English"

        val valAcq = csaBytes[4].toInt() and 0xFF
        val valOp = readUInt16(csaBytes, 5)
        val valTerm = readUInt24(csaBytes, 7)
        val valMinutes = readUInt24(csaBytes, 10)
        val valStatusByte = csaBytes[20].toInt() and 0xFF
        val valStatus = mapStatus((valStatusByte ushr 4) and 0x0F, 0.0)

        val valEvent = if (valMinutes > 0 || valTerm > 0 || valAcq > 0) {
            CsaValEvent(valMinutes, valAcq, valOp, valTerm, valStatus)
        } else {
            null
        }

        val history = mutableListOf<CsaHistoryEvent>()
        for (idx in 0 until 4) {
            val offset = 21 + idx * HISTORY_ENTRY_LENGTH
            val hAcq = csaBytes[offset].toInt() and 0xFF
            val hOp = readUInt16(csaBytes, offset + 1)
            val hTerm = readUInt24(csaBytes, offset + 3)
            val hMinutes = readUInt24(csaBytes, offset + 6)
            val hSeq = readUInt16(csaBytes, offset + 9)
            val hAmt = round2(readUInt16(csaBytes, offset + 11) / 10.0)

            val balStatus = readUInt24(csaBytes, offset + 13)
            val hBalBefore = round2(((balStatus ushr 4) and 0xFFFFF) / 10.0)
            val hStatus = mapStatus(balStatus and 0x0F, hAmt)

            if (hMinutes > 0 || hSeq > 0 || hTerm > 0) {
                history.add(
                    CsaHistoryEvent(
                        minutes = hMinutes,
                        seqNum = hSeq,
                        acquirerId = hAcq,
                        operatorId = hOp,
                        terminalId = hTerm,
                        amountRs = hAmt,
                        balanceBeforeRs = hBalBefore,
                        status = hStatus,
                        rawHex = csaBytes.copyOfRange(offset, offset + HISTORY_ENTRY_LENGTH).toHex()
                    )
                )
            }
        }

        return CsaDecodeResult(
            version = versionStr,
            language = language,
            valEvent = valEvent,
            historyEvents = history
        )
    }

    /**
     * Converts decoded CSA log records into sorted, deduplicated [EmvTransactionEntry] items
     * plus the latest known balance-after value (if available).
     */
    fun buildTransactions(
        decodedRecords: List<CsaDecodeResult>,
        effectiveDateIso: String?
    ): Pair<List<EmvTransactionEntry>, Double?> {
        data class RawItem(
            val minutes: Int,
            val index: Int,
            val acq: Int,
            val op: Int,
            val term: Int,
            val amountRs: Double,
            val balAfterRs: Double?,
            val status: String,
            val rawHex: String
        )

        val baseMillis = parseEffectiveDateMillis(effectiveDateIso)
        val rawItems = mutableListOf<RawItem>()
        var orderIdx = 0

        for (rec in decodedRecords) {
            val validHist = rec.historyEvents.filter { it.minutes > 0 || it.seqNum > 0 || it.terminalId > 0 }
            val ordered = if (validHist.size >= 2) {
                val firstMin = validHist.first().minutes
                val lastMin = validHist.last().minutes
                if (firstMin > 0 && lastMin > 0 && firstMin < lastMin) validHist.reversed() else validHist
            } else {
                validHist
            }

            for (h in ordered) {
                val balAfter = round2(h.balanceBeforeRs - h.amountRs)
                val status = when {
                    h.amountRs > 0.0 && h.status == "Entry" -> "Exit"
                    h.amountRs == 0.0 && h.status == "Exit" -> "Entry"
                    else -> h.status
                }
                rawItems.add(
                    RawItem(
                        minutes = h.minutes,
                        index = orderIdx++,
                        acq = h.acquirerId,
                        op = h.operatorId,
                        term = h.terminalId,
                        amountRs = h.amountRs,
                        balAfterRs = balAfter,
                        status = status,
                        rawHex = h.rawHex
                    )
                )
            }

            rec.valEvent?.let { v ->
                val exists = ordered.any {
                    it.acquirerId == v.acquirerId &&
                        it.operatorId == v.operatorId &&
                        it.terminalId == v.terminalId &&
                        it.minutes == v.minutes
                }
                if (!exists) {
                    rawItems.add(
                        RawItem(
                            minutes = v.minutes,
                            index = orderIdx++,
                            acq = v.acquirerId,
                            op = v.operatorId,
                            term = v.terminalId,
                            amountRs = 0.0,
                            balAfterRs = null,
                            status = v.status,
                            rawHex = ""
                        )
                    )
                }
            }
        }

        val sorted = rawItems.sortedWith(
            compareByDescending<RawItem> { it.minutes }.thenBy { it.index }
        )

        val dateFmt = SimpleDateFormat("yyyy-MM-dd", Locale.getDefault())
        val timeFmt = SimpleDateFormat("HH:mm", Locale.getDefault())

        val seenKeys = mutableSetOf<String>()
        val result = mutableListOf<EmvTransactionEntry>()
        var latestBalance: Double? = null

        for (item in sorted) {
            val txDate = Date(baseMillis + item.minutes.toLong() * 60_000L)
            val dateStr = dateFmt.format(txDate)
            val timeStr = timeFmt.format(txDate)
            val dedupeKey = "$dateStr|$timeStr|${item.acq}|${item.op}|${item.term}|${item.status.lowercase(Locale.US)}"
            if (!seenKeys.add(dedupeKey)) continue

            if (latestBalance == null && item.balAfterRs != null && item.balAfterRs >= 0.0) {
                latestBalance = item.balAfterRs
            }

            val detailStr = String.format(
                Locale.US,
                "Acq %02X · Op %04X · Term %06X",
                item.acq,
                item.op,
                item.term
            )

            result.add(
                EmvTransactionEntry(
                    date = dateStr,
                    time = timeStr,
                    amount = formatInr(item.amountRs),
                    currency = "INR",
                    txnType = item.status,
                    rawHex = item.rawHex,
                    balanceAfter = item.balAfterRs?.let { formatInr(it) },
                    details = detailStr
                )
            )
        }

        return result to latestBalance
    }

    private fun parseEffectiveDateMillis(dateStr: String?): Long {
        val clean = dateStr?.trim().orEmpty()
        if (clean.isEmpty()) return defaultBaseMillis()
        val formats = listOf("yyyy-MM-dd", "yyMMdd")
        for (pattern in formats) {
            val parsed = runCatching {
                SimpleDateFormat(pattern, Locale.US).apply {
                    timeZone = TimeZone.getDefault()
                }.parse(clean)
            }.getOrNull()
            if (parsed != null) return parsed.time
        }
        return defaultBaseMillis()
    }

    private fun defaultBaseMillis(): Long {
        return Calendar.getInstance(TimeZone.getDefault()).apply {
            set(2025, Calendar.JANUARY, 1, 0, 0, 0)
            set(Calendar.MILLISECOND, 0)
        }.timeInMillis
    }

    private fun mapStatus(code: Int, amount: Double): String = when (code) {
        0 -> if (amount == 0.0) "Entry" else "Exit"
        1 -> if (amount > 0.0) "Exit" else "Entry"
        2 -> "Penalty"
        3 -> "Ticket"
        else -> "Transaction ($code)"
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        if (offset + 1 >= data.size) return 0
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt24(data: ByteArray, offset: Int): Int {
        if (offset + 2 >= data.size) return 0
        return ((data[offset].toInt() and 0xFF) shl 16) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            (data[offset + 2].toInt() and 0xFF)
    }

    private fun round2(v: Double): Double = round(v * 100.0) / 100.0
}
