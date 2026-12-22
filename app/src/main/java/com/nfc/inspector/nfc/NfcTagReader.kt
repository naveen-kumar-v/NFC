package com.nfc.inspector.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.MifareClassic
import android.nfc.tech.MifareUltralight
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import android.nfc.tech.NfcF
import android.nfc.tech.NfcV
import com.nfc.inspector.nfc.HexUtils.toAsciiSafe
import com.nfc.inspector.nfc.HexUtils.toHex
import java.io.IOException
import java.util.UUID

object NfcTagReader {

    // Standard, publicly documented factory/forum keys only (never brute-forcing).
    private val DEFAULT_MIFARE_KEYS = listOf(
        MifareClassic.KEY_DEFAULT,
        MifareClassic.KEY_MIFARE_APPLICATION_DIRECTORY,
        MifareClassic.KEY_NFC_FORUM
    )

    fun readTag(tag: Tag): NfcScanResult {
        val uidHex = tag.id?.toHex(":") ?: "Unknown"
        val techList = tag.techList.map { it.substringAfterLast('.') }
        val properties = mutableListOf<KeyValueItem>()
        val detectedValues = mutableListOf<KeyValueItem>()
        val ndefRecords = mutableListOf<NdefRecordInfo>()
        val memoryBlocks = mutableListOf<MemoryBlock>()
        val apduLog = mutableListOf<ApduExchange>()
        val warnings = mutableListOf<String>()
        var emvInfo: EmvCardInfo? = null
        var chipHint: String? = null

        // Multi-format UIDs (useful for door access badges, water ATM cards, inventory tags)
        properties.addAll(TagDiagnostics.formatUidVariants(tag.id))

        // 1. NDEF
        Ndef.get(tag)?.let { ndef ->
            try {
                ndef.connect()
                properties.add(KeyValueItem("NDEF Type", ndef.type.ifBlank { "Standard" }))
                properties.add(KeyValueItem("NDEF Max Size", "${ndef.maxSize} bytes"))
                properties.add(KeyValueItem("Writable", if (ndef.isWritable) "Yes" else "No (Read-only)"))
                properties.add(KeyValueItem("Can Make Read-Only", if (ndef.canMakeReadOnly()) "Yes" else "No"))

                val msg = ndef.ndefMessage ?: ndef.cachedNdefMessage
                ndefRecords.addAll(NdefParser.parseMessage(msg))
            } catch (e: Exception) {
                warnings.add("NDEF read error: ${e.message ?: "unknown"}")
            } finally {
                safeClose { ndef.close() }
            }
        }

        if (NdefFormatable.get(tag) != null) {
            properties.add(KeyValueItem("NDEF Formatable", "Yes (currently unformatted)"))
        }

        // 2. NfcA (ISO 14443-3A)
        NfcA.get(tag)?.let { nfcA ->
            val atqa = nfcA.atqa
            val sak = nfcA.sak.toInt() and 0xFF
            chipHint = TagDiagnostics.identifyChipFromAtqaSak(atqa, sak)
            detectedValues.add(KeyValueItem("Chip Type", chipHint!!))
            properties.add(KeyValueItem("NfcA ATQA", atqa.toHex()))
            properties.add(KeyValueItem("NfcA SAK", "%02X".format(sak)))
            properties.add(KeyValueItem("NfcA Max Transceive", "${nfcA.maxTransceiveLength} bytes"))
        }

        // 3. NfcB (ISO 14443-3B)
        NfcB.get(tag)?.let { nfcB ->
            properties.add(KeyValueItem("NfcB Application Data", nfcB.applicationData.toHex()))
            properties.add(KeyValueItem("NfcB Protocol Info", nfcB.protocolInfo.toHex()))
            properties.add(KeyValueItem("NfcB Max Transceive", "${nfcB.maxTransceiveLength} bytes"))
        }

        // 4. NfcF (FeliCa)
        NfcF.get(tag)?.let { nfcF ->
            val sysCodeHex = nfcF.systemCode.toHex("")
            val sysDesc = TagDiagnostics.describeFelicaSystemCode(sysCodeHex)
            detectedValues.add(KeyValueItem("FeliCa System", sysDesc))
            properties.add(KeyValueItem("FeliCa Manufacturer (PMm)", nfcF.manufacturer.toHex()))
            properties.add(KeyValueItem("FeliCa System Code", nfcF.systemCode.toHex()))
            properties.add(KeyValueItem("FeliCa Max Transceive", "${nfcF.maxTransceiveLength} bytes"))
        }

        // 5. NfcV (ISO 15693)
        NfcV.get(tag)?.let { nfcV ->
            properties.add(KeyValueItem("NfcV DSFID", "%02X".format(nfcV.dsfId.toInt() and 0xFF)))
            properties.add(KeyValueItem("NfcV Response Flags", "%02X".format(nfcV.responseFlags.toInt() and 0xFF)))
            properties.add(KeyValueItem("NfcV Max Transceive", "${nfcV.maxTransceiveLength} bytes"))
            readNfcV(nfcV, properties, detectedValues, memoryBlocks, warnings)
        }

        // 6. IsoDep (EMV / NCMC / Food Wallet / DESFire / Door Access Smart Cards)
        IsoDep.get(tag)?.let { isoDep ->
            try {
                isoDep.connect()
                isoDep.timeout = 5000
                isoDep.historicalBytes?.takeIf { it.isNotEmpty() }?.let {
                    properties.add(KeyValueItem("IsoDep Historical Bytes", it.toHex()))
                }
                isoDep.hiLayerResponse?.takeIf { it.isNotEmpty() }?.let {
                    properties.add(KeyValueItem("IsoDep Hi-Layer Response", it.toHex()))
                }
                properties.add(KeyValueItem("IsoDep Max Transceive", "${isoDep.maxTransceiveLength} bytes"))
                properties.add(KeyValueItem("Extended Length APDUs", if (isoDep.isExtendedLengthApduSupported) "Supported" else "No"))

                val emvOut = EmvCardReader.read(isoDep)
                emvInfo = emvOut.emvInfo
                apduLog.addAll(emvOut.apduLog)
                detectedValues.addAll(emvOut.extraDetectedValues)
            } catch (e: IOException) {
                warnings.add("IsoDep connection error: ${e.message ?: "tag lost"}")
            } finally {
                safeClose { isoDep.close() }
            }
        }

        // 7. MifareClassic (read-only using standard factory keys + NXP Value Block decoding)
        MifareClassic.get(tag)?.let { mfc ->
            readMifareClassic(mfc, properties, detectedValues, memoryBlocks, warnings)
        }

        // 8. MifareUltralight / NTAG
        MifareUltralight.get(tag)?.let { mfu ->
            readMifareUltralight(mfu, properties, detectedValues, memoryBlocks, warnings)
        }

        val (title, category, highlight) = summarizeScan(
            techList = techList,
            emvInfo = emvInfo,
            ndefRecords = ndefRecords,
            detectedValues = detectedValues,
            chipHint = chipHint,
            uidHex = uidHex
        )

        return NfcScanResult(
            id = UUID.randomUUID().toString(),
            timestampMs = System.currentTimeMillis(),
            uidHex = uidHex,
            title = title,
            category = category,
            primaryHighlight = highlight,
            techList = techList,
            properties = properties,
            ndefRecords = ndefRecords,
            emvInfo = emvInfo,
            memoryBlocks = memoryBlocks,
            apduLog = apduLog,
            warnings = warnings,
            detectedValues = detectedValues
        )
    }

    private fun readMifareClassic(
        mfc: MifareClassic,
        properties: MutableList<KeyValueItem>,
        detectedValues: MutableList<KeyValueItem>,
        memoryBlocks: MutableList<MemoryBlock>,
        warnings: MutableList<String>
    ) {
        try {
            mfc.connect()
            val typeStr = when (mfc.type) {
                MifareClassic.TYPE_CLASSIC -> "Classic"
                MifareClassic.TYPE_PLUS -> "Plus"
                MifareClassic.TYPE_PRO -> "Pro"
                else -> "Unknown"
            }
            properties.add(KeyValueItem("MIFARE Type", "MIFARE $typeStr"))
            properties.add(KeyValueItem("Memory Size", "${mfc.size} bytes"))
            properties.add(KeyValueItem("Sectors", "${mfc.sectorCount}"))
            properties.add(KeyValueItem("Blocks", "${mfc.blockCount}"))

            var lockedSectors = 0
            var readableSectors = 0
            var valueBlockCount = 0

            for (sector in 0 until mfc.sectorCount) {
                val authenticated = DEFAULT_MIFARE_KEYS.any { key ->
                    try {
                        mfc.authenticateSectorWithKeyA(sector, key) ||
                            mfc.authenticateSectorWithKeyB(sector, key)
                    } catch (_: Exception) {
                        false
                    }
                }

                if (!authenticated) {
                    lockedSectors++
                    memoryBlocks.add(
                        MemoryBlock(
                            label = "Sector $sector",
                            hex = "",
                            ascii = "",
                            isLocked = true
                        )
                    )
                    continue
                }

                readableSectors++
                val firstBlock = mfc.sectorToBlock(sector)
                val blockCount = mfc.getBlockCountInSector(sector)
                for (b in 0 until blockCount) {
                    val blockIndex = firstBlock + b
                    try {
                        val data = mfc.readBlock(blockIndex)
                        val isDataBlock = (b < blockCount - 1) && !(sector == 0 && b == 0)
                        val valueInt = if (isDataBlock) TagDiagnostics.parseMifareValueBlock(data) else null
                        if (valueInt != null) {
                            valueBlockCount++
                            detectedValues.add(
                                KeyValueItem("Value Block S$sector/B$blockIndex", "$valueInt (raw unit)")
                            )
                        }
                        memoryBlocks.add(
                            MemoryBlock(
                                label = "S$sector / B$blockIndex",
                                hex = data.toHex(),
                                ascii = if (valueInt != null) "VAL=$valueInt | ${data.toAsciiSafe()}" else data.toAsciiSafe()
                            )
                        )
                    } catch (_: IOException) {
                        memoryBlocks.add(
                            MemoryBlock(
                                label = "S$sector / B$blockIndex",
                                hex = "",
                                ascii = "",
                                isLocked = true
                            )
                        )
                    }
                }
            }

            detectedValues.add(
                KeyValueItem(
                    "MIFARE Access",
                    "$readableSectors / ${mfc.sectorCount} sectors readable (factory keys)"
                )
            )
            if (valueBlockCount == 0 && lockedSectors > 0) {
                warnings.add("Water ATM, door access, and prepaid MIFARE cards commonly store balances/credentials inside protected sectors using issuer-specific keys.")
            }
            if (lockedSectors > 0) {
                warnings.add("$lockedSectors of ${mfc.sectorCount} MIFARE sectors are protected with non-default keys.")
            }
        } catch (e: IOException) {
            warnings.add("MIFARE Classic read error: ${e.message ?: "tag lost"}")
        } finally {
            safeClose { mfc.close() }
        }
    }

    private fun readMifareUltralight(
        mfu: MifareUltralight,
        properties: MutableList<KeyValueItem>,
        detectedValues: MutableList<KeyValueItem>,
        memoryBlocks: MutableList<MemoryBlock>,
        warnings: MutableList<String>
    ) {
        try {
            mfu.connect()
            val typeStr = when (mfu.type) {
                MifareUltralight.TYPE_ULTRALIGHT -> "Ultralight / NTAG"
                MifareUltralight.TYPE_ULTRALIGHT_C -> "Ultralight C"
                else -> "Unknown"
            }
            properties.add(KeyValueItem("MIFARE Type", "MIFARE $typeStr"))

            // Read up to 64 pages in 4-page (16-byte) chunks, stopping gracefully at end of tag
            val pageData = mutableListOf<ByteArray>()
            var page = 0
            while (page < 64) {
                try {
                    val chunk = mfu.readPages(page)
                    for (sub in 0 until 4) {
                        val offset = sub * 4
                        if (offset + 4 <= chunk.size) {
                            val pageBytes = chunk.copyOfRange(offset, offset + 4)
                            pageData.add(pageBytes)
                            memoryBlocks.add(
                                MemoryBlock(
                                    label = "Page %02d".format(page + sub),
                                    hex = pageBytes.toHex(),
                                    ascii = pageBytes.toAsciiSafe()
                                )
                            )
                        }
                    }
                    page += 4
                } catch (_: IOException) {
                    break
                }
            }

            // Inspect Capability Container (Page 3) for NTAG size hints
            if (pageData.size > 3) {
                val cc = pageData[3]
                val magic = cc[0].toInt() and 0xFF
                val sizeByte = cc[2].toInt() and 0xFF
                if (magic == 0xE1 && sizeByte > 0) {
                    val userBytes = sizeByte * 8
                    val ntagHint = when (userBytes) {
                        144 -> "NTAG213 (~144 B user)"
                        504 -> "NTAG215 (~504 B user)"
                        888 -> "NTAG216 (~888 B user)"
                        48 -> "Ultralight (~48 B user)"
                        else -> "Type 2 Tag ($userBytes B user)"
                    }
                    detectedValues.add(KeyValueItem("Type 2 Layout", ntagHint))
                    properties.add(KeyValueItem("Capability Container (CC)", cc.toHex()))
                }
            }
            if (pageData.isNotEmpty()) {
                detectedValues.add(KeyValueItem("Pages Read", "${pageData.size} pages (${pageData.size * 4} bytes)"))
            }
        } catch (e: IOException) {
            warnings.add("MIFARE Ultralight read error: ${e.message ?: "tag lost"}")
        } finally {
            safeClose { mfu.close() }
        }
    }

    private fun readNfcV(
        nfcV: NfcV,
        properties: MutableList<KeyValueItem>,
        detectedValues: MutableList<KeyValueItem>,
        memoryBlocks: MutableList<MemoryBlock>,
        warnings: MutableList<String>
    ) {
        try {
            nfcV.connect()
            var maxBlocksToRead = 32

            // Try ISO 15693 Get System Information (0x2B)
            try {
                val sysResp = nfcV.transceive(byteArrayOf(0x02, 0x2B))
                if (sysResp.size >= 10 && sysResp[0].toInt() == 0x00) {
                    val infoFlags = sysResp[1].toInt() and 0xFF
                    var idx = 10 // skip flag + infoFlag + 8-byte UID
                    if ((infoFlags and 0x01) != 0 && idx < sysResp.size) {
                        properties.add(KeyValueItem("NfcV Info DSFID", "%02X".format(sysResp[idx].toInt() and 0xFF)))
                        idx++
                    }
                    if ((infoFlags and 0x02) != 0 && idx < sysResp.size) {
                        properties.add(KeyValueItem("NfcV AFI", "%02X".format(sysResp[idx].toInt() and 0xFF)))
                        idx++
                    }
                    if ((infoFlags and 0x04) != 0 && idx + 1 < sysResp.size) {
                        val numBlocks = (sysResp[idx].toInt() and 0xFF) + 1
                        val blockSize = (sysResp[idx + 1].toInt() and 0x1F) + 1
                        maxBlocksToRead = numBlocks.coerceAtMost(64)
                        detectedValues.add(KeyValueItem("ISO 15693 Memory", "$numBlocks blocks × $blockSize B = ${numBlocks * blockSize} B"))
                        properties.add(KeyValueItem("NfcV Total Blocks", "$numBlocks"))
                        properties.add(KeyValueItem("NfcV Block Size", "$blockSize bytes"))
                        idx += 2
                    }
                    if ((infoFlags and 0x08) != 0 && idx < sysResp.size) {
                        properties.add(KeyValueItem("NfcV IC Ref", "%02X".format(sysResp[idx].toInt() and 0xFF)))
                    }
                }
            } catch (_: IOException) {
            }

            // Read blocks via ISO 15693 Read Single Block (0x20)
            var readCount = 0
            for (block in 0 until maxBlocksToRead) {
                val cmd = byteArrayOf(0x02, 0x20, block.toByte())
                val resp = try {
                    nfcV.transceive(cmd)
                } catch (_: IOException) {
                    break
                }
                if (resp.size >= 2 && resp[0].toInt() == 0x00) {
                    val data = resp.copyOfRange(1, resp.size)
                    memoryBlocks.add(
                        MemoryBlock(
                            label = "Block %02d".format(block),
                            hex = data.toHex(),
                            ascii = data.toAsciiSafe()
                        )
                    )
                    readCount++
                } else {
                    break
                }
            }
            if (readCount > 0) {
                properties.add(KeyValueItem("NfcV Blocks Read", "$readCount"))
            }
        } catch (e: IOException) {
            warnings.add("NfcV read error: ${e.message ?: "tag lost"}")
        } finally {
            safeClose { nfcV.close() }
        }
    }

    private fun summarizeScan(
        techList: List<String>,
        emvInfo: EmvCardInfo?,
        ndefRecords: List<NdefRecordInfo>,
        detectedValues: List<KeyValueItem>,
        chipHint: String?,
        uidHex: String
    ): Triple<String, String, String?> {
        if (emvInfo != null) {
            val title = emvInfo.primaryLabel.ifBlank { emvInfo.detectedScheme }
            val highlight = emvInfo.balances.firstOrNull()?.let { "${it.label}: ${it.amount}" }
                ?: emvInfo.maskedPan
            return Triple(title, emvInfo.detectedScheme, highlight)
        }
        val desfireChip = detectedValues.firstOrNull { it.key == "DESFire Chip" }
        if (desfireChip != null) {
            val apps = detectedValues.firstOrNull { it.key.startsWith("DESFire App IDs") }
            return Triple("MIFARE DESFire", "Smart Card / Access", apps?.value ?: desfireChip.value)
        }
        if (ndefRecords.isNotEmpty()) {
            val first = ndefRecords.first()
            val title = first.summary
            val highlight = first.payloadText.takeIf { it.isNotBlank() }?.take(80)
            return Triple(title, chipHint ?: "NDEF Tag", highlight)
        }
        val valueBlock = detectedValues.firstOrNull { it.key.startsWith("Value Block") }
        val category = when {
            techList.contains("MifareClassic") -> "MIFARE Classic"
            techList.contains("MifareUltralight") -> "MIFARE Ultralight / NTAG"
            techList.contains("NfcF") -> "FeliCa (NfcF)"
            techList.contains("NfcV") -> "ISO 15693 (NfcV)"
            techList.contains("IsoDep") -> "ISO-DEP Smart Card"
            techList.contains("NfcB") -> "ISO 14443-3B"
            techList.contains("NfcA") -> "ISO 14443-3A"
            else -> "NFC Tag"
        }
        val title = chipHint?.takeIf { it.isNotBlank() } ?: category
        val highlight = valueBlock?.let { "${it.key}: ${it.value}" } ?: "UID: $uidHex"
        return Triple(title, category, highlight)
    }

    private inline fun safeClose(action: () -> Unit) {
        try {
            action()
        } catch (_: Exception) {
        }
    }
}
