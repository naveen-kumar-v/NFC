package com.nfc.inspector.nfc

import com.nfc.inspector.nfc.HexUtils.toHex

/**
 * Standard, public NFC hardware and EMV tag diagnostics (read-only).
 */
object TagDiagnostics {

    /**
     * Formats a tag UID in common representations used by door access panels,
     * water ATM readers, and inventory scanners.
     */
    fun formatUidVariants(id: ByteArray?): List<KeyValueItem> {
        if (id == null || id.isEmpty()) return emptyList()
        val items = mutableListOf<KeyValueItem>()
        items.add(KeyValueItem("UID (Hex)", id.toHex(":")))
        items.add(KeyValueItem("UID (Compact)", id.toHex("")))
        if (id.size > 1) {
            val reversed = id.reversedArray()
            items.add(KeyValueItem("UID (Reversed)", reversed.toHex(":")))
        }
        if (id.size <= 8) {
            var leDecimal = 0L
            for (i in id.indices) {
                leDecimal = leDecimal or ((id[i].toLong() and 0xFFL) shl (8 * i))
            }
            var beDecimal = 0L
            for (b in id) {
                beDecimal = (beDecimal shl 8) or (b.toLong() and 0xFFL)
            }
            items.add(KeyValueItem("UID (Dec, Big-Endian)", beDecimal.toString()))
            items.add(KeyValueItem("UID (Dec, Little-Endian)", leDecimal.toString()))
        }
        items.add(KeyValueItem("UID Length", "${id.size} bytes"))
        return items
    }

    /**
     * Identifies common ISO 14443-3A chip families from ATQA and SAK (per NXP AN10833).
     */
    fun identifyChipFromAtqaSak(atqa: ByteArray, sakByte: Int): String {
        val atqaHex = atqa.toHex("").uppercase()
        val sak = sakByte and 0xFF

        return when {
            sak == 0x00 && (atqaHex == "4400" || atqaHex == "0044") ->
                "MIFARE Ultralight / NTAG21x (Type 2)"
            sak == 0x09 -> "MIFARE Mini (0.3K)"
            sak == 0x08 && (atqaHex == "0400" || atqaHex == "0004") ->
                "MIFARE Classic 1K / Plus (SL1)"
            sak == 0x08 && (atqaHex == "4400" || atqaHex == "0044") ->
                "MIFARE Classic 1K (7-byte UID)"
            sak == 0x18 -> "MIFARE Classic 4K / Plus (SL1)"
            sak == 0x88 -> "Infineon MIFARE Classic 1K"
            sak == 0x10 -> "MIFARE Plus 2K (SL2)"
            sak == 0x11 -> "MIFARE Plus 4K (SL2)"
            sak == 0x20 && (atqaHex == "4403" || atqaHex == "0344") ->
                "MIFARE DESFire / Plus EVx (ISO 14443-4)"
            sak == 0x20 && (atqaHex == "4400" || atqaHex == "0044") ->
                "Smart Card / EMV / MIFARE Plus SL3 (ISO 14443-4)"
            sak == 0x20 -> "ISO 14443-4 Smart Card (IsoDep)"
            sak == 0x28 -> "SmartMX / JCOP (MIFARE Classic + ISO-DEP)"
            sak == 0x38 -> "SmartMX / JCOP 4K"
            sak == 0x01 -> "TNP3xxx / Toys-to-Life Tag"
            (sak and 0x20) != 0 -> "ISO 14443-4 Compliant Smart Card"
            else -> "ISO 14443-3A Tag (ATQA $atqaHex, SAK %02X)".format(sak)
        }
    }

    /**
     * Checks if a 16-byte MIFARE Classic block is formatted as a standard NXP Value Block.
     * Layout: [V0 V1 V2 V3] [~V0 ~V1 ~V2 ~V3] [V0 V1 V2 V3] [Addr ~Addr Addr ~Addr]
     * Returns the signed 32-bit little-endian integer value if valid, else null.
     */
    fun parseMifareValueBlock(block: ByteArray): Int? {
        if (block.size != 16) return null
        for (i in 0..3) {
            val v = block[i].toInt() and 0xFF
            val inv = block[i + 4].toInt() and 0xFF
            val v2 = block[i + 8].toInt() and 0xFF
            if (v != v2 || (v xor 0xFF) != inv) return null
        }
        val a0 = block[12].toInt() and 0xFF
        val a1 = block[13].toInt() and 0xFF
        val a2 = block[14].toInt() and 0xFF
        val a3 = block[15].toInt() and 0xFF
        if (a0 != a2 || a1 != a3 || (a0 xor 0xFF) != a1) return null

        return (block[0].toInt() and 0xFF) or
            ((block[1].toInt() and 0xFF) shl 8) or
            ((block[2].toInt() and 0xFF) shl 16) or
            ((block[3].toInt() and 0xFF) shl 24)
    }

    /**
     * Identifies common public FeliCa system codes.
     */
    fun describeFelicaSystemCode(codeHex: String): String {
        return when (codeHex.replace(" ", "").uppercase()) {
            "0003" -> "Suica / PASMO / ICOCA (Japan Transit)"
            "FE00" -> "Common Area (Edy / FeliCa Standard)"
            "8008" -> "Suica / CyberAgent / FeliCa Lite"
            "88B4" -> "FeliCa Lite-S"
            "8005" -> "nanaco / WAON"
            "811C" -> "Octopus (Hong Kong)"
            "80DE" -> "FeliCa Plug"
            "FFFF" -> "Wildcard System Code"
            else -> "System Code $codeHex"
        }
    }

    /**
     * Identifies ISO 3166-1 numeric country codes commonly seen in EMV tag 5F28 / 9F1A.
     */
    fun formatCountryCode(codeHex: String): String {
        return when (codeHex.replace(" ", "").uppercase()) {
            "0356" -> "India (0356)"
            "0840" -> "United States (0840)"
            "0826" -> "United Kingdom (0826)"
            "0978" -> "Eurozone (0978)"
            "0784" -> "UAE (0784)"
            "0702" -> "Singapore (0702)"
            "0392" -> "Japan (0392)"
            "0036" -> "Australia (0036)"
            "0124" -> "Canada (0124)"
            "0156" -> "China (0156)"
            "0410" -> "South Korea (0410)"
            "0276" -> "Germany (0276)"
            "0250" -> "France (0250)"
            "0458" -> "Malaysia (0458)"
            "0764" -> "Thailand (0764)"
            "0682" -> "Saudi Arabia (0682)"
            else -> codeHex
        }
    }

    /**
     * Decodes EMV tag 9F07 (Application Usage Control) into human-readable capabilities.
     */
    fun decodeAuc(bytes: ByteArray): String {
        if (bytes.size < 2) return bytes.toHex()
        val b1 = bytes[0].toInt() and 0xFF
        val b2 = bytes[1].toInt() and 0xFF
        val flags = mutableListOf<String>()
        if ((b1 and 0x80) != 0) flags.add("Domestic Cash")
        if ((b1 and 0x40) != 0) flags.add("International Cash")
        if ((b1 and 0x20) != 0) flags.add("Domestic Goods")
        if ((b1 and 0x10) != 0) flags.add("International Goods")
        if ((b1 and 0x08) != 0) flags.add("Domestic Services")
        if ((b1 and 0x04) != 0) flags.add("International Services")
        if ((b1 and 0x02) != 0) flags.add("ATM")
        if ((b1 and 0x01) != 0) flags.add("Non-ATM Terminals")
        if ((b2 and 0x80) != 0) flags.add("Domestic Cashback")
        if ((b2 and 0x40) != 0) flags.add("International Cashback")
        return if (flags.isEmpty()) "None" else flags.joinToString(", ")
    }

    /**
     * Human-readable names for common EMV / RuPay tags shown in the Technical tab.
     */
    fun emvTagName(tag: String): String = when (tag.uppercase()) {
        "4F" -> "Application Identifier (AID)"
        "50" -> "Application Label"
        "57" -> "Track 2 Equivalent Data"
        "5A" -> "PAN (Masked in UI)"
        "5F20" -> "Cardholder Name"
        "5F24" -> "Application Expiration Date"
        "5F25" -> "Application Effective Date"
        "5F28" -> "Issuer Country Code"
        "5F2A" -> "Transaction Currency Code"
        "5F2D" -> "Language Preference"
        "5F30" -> "Service Code"
        "5F34" -> "PAN Sequence Number"
        "82" -> "Application Interchange Profile (AIP)"
        "84" -> "Dedicated File (DF) Name"
        "87" -> "Application Priority Indicator"
        "8C" -> "CDOL1"
        "8D" -> "CDOL2"
        "8E" -> "CVM List"
        "94" -> "Application File Locator (AFL)"
        "9F07" -> "Application Usage Control (AUC)"
        "9F08" -> "Application Version Number"
        "9F10" -> "Issuer Application Data (IAD)"
        "9F11" -> "Issuer Code Table Index"
        "9F12" -> "Application Preferred Name"
        "9F13" -> "Last Online ATC Register"
        "9F14" -> "Lower Consecutive Offline Limit"
        "9F17" -> "PIN Try Counter"
        "9F19" -> "Token Requestor ID"
        "9F23" -> "Upper Consecutive Offline Limit"
        "9F24" -> "Payment Account Reference (PAR)"
        "9F2A" -> "Kernel Identifier"
        "9F36" -> "Application Transaction Counter (ATC)"
        "9F38" -> "PDOL"
        "9F42" -> "Application Currency Code"
        "9F4D" -> "Log Entry (SFI / Records)"
        "9F4F" -> "Log Format"
        "9F50" -> "Offline Accumulator Balance"
        "9F5D" -> "Available Offline Spending / App Cap"
        "9F6C" -> "Card Transaction Qualifiers (CTQ)"
        "9F6E" -> "Form Factor Indicator"
        "9F77" -> "EC Balance Limit"
        "9F79" -> "EC Offline Balance"
        "DF33" -> "RuPay/NCMC Service Data (Balance)"
        else -> "Tag $tag"
    }
}
