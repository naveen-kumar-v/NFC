package com.nfc.inspector.nfc

import android.nfc.NdefMessage
import android.nfc.NdefRecord
import com.nfc.inspector.nfc.HexUtils.toAsciiSafe
import com.nfc.inspector.nfc.HexUtils.toHex
import java.nio.charset.Charset

object NdefParser {

    private val URI_PREFIXES = arrayOf(
        "",
        "http://www.",
        "https://www.",
        "http://",
        "https://",
        "tel:",
        "mailto:",
        "ftp://anonymous:anonymous@",
        "ftp://ftp.",
        "ftps://",
        "sftp://",
        "smb://",
        "nfs://",
        "ftp://",
        "dav://",
        "news:",
        "telnet://",
        "imap:",
        "rtsp://",
        "urn:",
        "pop:",
        "sip:",
        "sips:",
        "tftp:",
        "btspp://",
        "btl2cap://",
        "btgoep://",
        "tcpobex://",
        "irdaobex://",
        "file://",
        "urn:epc:id:",
        "urn:epc:tag:",
        "urn:epc:pat:",
        "urn:epc:raw:",
        "urn:epc:",
        "urn:nfc:"
    )

    fun parseMessage(message: NdefMessage?): List<NdefRecordInfo> {
        if (message == null) return emptyList()
        return message.records.map { parseRecord(it) }
    }

    private fun parseRecord(record: NdefRecord): NdefRecordInfo {
        val tnfName = when (record.tnf) {
            NdefRecord.TNF_WELL_KNOWN -> "Well-Known"
            NdefRecord.TNF_MIME_MEDIA -> "MIME Media"
            NdefRecord.TNF_ABSOLUTE_URI -> "Absolute URI"
            NdefRecord.TNF_EXTERNAL_TYPE -> "External"
            NdefRecord.TNF_EMPTY -> "Empty"
            NdefRecord.TNF_UNCHANGED -> "Unchanged"
            else -> "Unknown (${record.tnf})"
        }

        val typeStr = String(record.type, Charsets.UTF_8)
        val payload = record.payload ?: ByteArray(0)
        val payloadHex = payload.toHex()

        val (summary, text) = when {
            record.tnf == NdefRecord.TNF_WELL_KNOWN && record.type.contentEquals(NdefRecord.RTD_TEXT) -> {
                val parsed = parseTextPayload(payload)
                "Text record" to parsed
            }
            record.tnf == NdefRecord.TNF_WELL_KNOWN && record.type.contentEquals(NdefRecord.RTD_URI) -> {
                val uri = parseUriPayload(payload)
                "URI record" to uri
            }
            record.tnf == NdefRecord.TNF_WELL_KNOWN && record.type.contentEquals(NdefRecord.RTD_SMART_POSTER) -> {
                val nested = try {
                    val subMsg = NdefMessage(payload)
                    parseMessage(subMsg).joinToString(" | ") { it.payloadText }
                } catch (_: Exception) {
                    payload.toAsciiSafe()
                }
                "Smart Poster" to nested
            }
            record.tnf == NdefRecord.TNF_MIME_MEDIA -> {
                "MIME ($typeStr)" to payload.toString(Charsets.UTF_8)
            }
            record.tnf == NdefRecord.TNF_ABSOLUTE_URI -> {
                "Absolute URI" to typeStr
            }
            record.tnf == NdefRecord.TNF_EXTERNAL_TYPE -> {
                "External ($typeStr)" to payload.toAsciiSafe()
            }
            record.tnf == NdefRecord.TNF_EMPTY -> {
                "Empty record" to ""
            }
            else -> {
                "Raw record" to payload.toAsciiSafe()
            }
        }

        return NdefRecordInfo(
            tnf = tnfName,
            type = typeStr.ifBlank { "—" },
            summary = summary,
            payloadText = text.trim(),
            payloadHex = payloadHex
        )
    }

    private fun parseTextPayload(payload: ByteArray): String {
        if (payload.isEmpty()) return ""
        val status = payload[0].toInt() and 0xFF
        val isUtf16 = (status and 0x80) != 0
        val langLength = status and 0x3F
        if (1 + langLength > payload.size) return payload.toAsciiSafe()
        val lang = String(payload, 1, langLength, Charsets.US_ASCII)
        val charset: Charset = if (isUtf16) Charsets.UTF_16 else Charsets.UTF_8
        val content = String(payload, 1 + langLength, payload.size - 1 - langLength, charset)
        return if (lang.isNotEmpty()) "[$lang] $content" else content
    }

    private fun parseUriPayload(payload: ByteArray): String {
        if (payload.isEmpty()) return ""
        val prefixCode = payload[0].toInt() and 0xFF
        val prefix = if (prefixCode in URI_PREFIXES.indices) URI_PREFIXES[prefixCode] else ""
        val rest = String(payload, 1, payload.size - 1, Charsets.UTF_8)
        return prefix + rest
    }
}
