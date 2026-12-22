package com.nfc.inspector.nfc

object HexUtils {
    private val HEX_CHARS = "0123456789ABCDEF".toCharArray()

    fun ByteArray.toHex(separator: String = " "): String {
        if (isEmpty()) return ""
        val sb = StringBuilder(size * (2 + separator.length))
        for (i in indices) {
            if (i > 0 && separator.isNotEmpty()) sb.append(separator)
            val v = this[i].toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun String.hexToBytes(): ByteArray {
        val clean = replace(" ", "").replace(":", "").replace("-", "").trim()
        require(clean.length % 2 == 0) { "Hex string must have even length: $clean" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun ByteArray.toAsciiSafe(): String {
        return buildString(size) {
            for (b in this@toAsciiSafe) {
                val c = b.toInt() and 0xFF
                append(if (c in 0x20..0x7E) c.toChar() else '.')
            }
        }
    }

    fun formatIsoCurrencyCode(codeHex: String): String {
        return when (codeHex.replace(" ", "").uppercase()) {
            "0356" -> "INR"
            "0840" -> "USD"
            "0978" -> "EUR"
            "0826" -> "GBP"
            "0392" -> "JPY"
            "0784" -> "AED"
            "0702" -> "SGD"
            "0036" -> "AUD"
            "0124" -> "CAD"
            "0156" -> "CNY"
            "0410" -> "KRW"
            else -> if (codeHex.isBlank()) "" else "CC-$codeHex"
        }
    }

    fun formatBcdAmount(bytes: ByteArray, currencyCode: String = ""): String {
        val rawDigits = bytes.toHex("").trimStart('0').ifEmpty { "0" }
        val amountFormatted = if (rawDigits.length <= 2) {
            "0.${rawDigits.padStart(2, '0')}"
        } else {
            val major = rawDigits.dropLast(2)
            val minor = rawDigits.takeLast(2)
            val majorGrouped = major.reversed().chunked(3).joinToString(",").reversed()
            "$majorGrouped.$minor"
        }
        val currency = formatIsoCurrencyCode(currencyCode)
        return if (currency.isNotEmpty()) "$currency $amountFormatted" else amountFormatted
    }

    fun maskPan(panRaw: String): String {
        val digits = panRaw.filter { it.isDigit() }
        if (digits.length < 8) return digits
        val first4 = digits.take(4)
        val last4 = digits.takeLast(4)
        val maskedCount = (digits.length - 8).coerceAtLeast(4)
        val middle = "•".repeat(maskedCount).chunked(4).joinToString(" ")
        return "$first4 $middle $last4"
    }
}
