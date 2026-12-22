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

    private val DEFAULT_MIFARE_KEYS = listOf(
        MifareClassic.KEY_DEFAULT,
        MifareClassic.KEY_MIFARE_APPLICATION_DIRECTORY,
        MifareClassic.KEY_NFC_FORUM
    )

    fun readTag(tag: Tag): NfcScanResult {
        val uidHex = tag.id?.toHex(":") ?: "Unknown"
        val techList = tag.techList.map { it.substringAfterLast('.') }
        val properties = mutableListOf<KeyValueItem>()
        val ndefRecords = mutableListOf<NdefRecordInfo>()
        val memoryBlocks = mutableListOf<MemoryBlock>()
        val apduLog = mutableListOf<ApduExchange>()
        val warnings = mutableListOf<String>()
        var emvInfo: EmvCardInfo? = null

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
            properties.add(KeyValueItem("NfcA ATQA", nfcA.atqa.toHex()))
            properties.add(KeyValueItem("NfcA SAK", "%02X".format(nfcA.sak.toInt() and 0xFF)))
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
            properties.add(KeyValueItem("FeliCa Manufacturer (PMm)", nfcF.manufacturer.toHex()))
            properties.add(KeyValueItem("FeliCa System Code", nfcF.systemCode.toHex()))
            properties.add(KeyValueItem("FeliCa Max Transceive", "${nfcF.maxTransceiveLength} bytes"))
        }

        // 5. NfcV (ISO 15693)
        NfcV.get(tag)?.let { nfcV ->
            properties.add(KeyValueItem("NfcV DSFID", "%02X".format(nfcV.dsfId.toInt() and 0xFF)))
            properties.add(KeyValueItem("NfcV Response Flags", "%02X".format(nfcV.responseFlags.toInt() and 0xFF)))
            properties.add(KeyValueItem("NfcV Max Transceive", "${nfcV.maxTransceiveLength} bytes"))
            readNfcVBlocks(nfcV, properties, memoryBlocks, warnings)
        }

        // 6. IsoDep (EMV / NCMC / Smart Cards / DESFire)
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
            } catch (e: IOException) {
                warnings.add("IsoDep connection error: ${e.message ?: "tag lost"}")
            } finally {
                safeClose { isoDep.close() }
            }
        }

        // 7. MifareClassic (read-only using standard default keys only)
        MifareClassic.get(tag)?.let { mfc ->
            readMifareClassic(mfc, properties, memoryBlocks, warnings)
        }

        // 8. MifareUltralight
        MifareUltralight.get(tag)?.let { mfu ->
            readMifareUltralight(mfu, properties, memoryBlocks, warnings)
        }

        val (title, category, highlight) = summarizeScan(
            techList = techList,
            emvInfo = emvInfo,
            ndefRecords = ndefRecords,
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
            warnings = warnings
        )
    }

    private fun readMifareClassic(
        mfc: MifareClassic,
        properties: MutableList<KeyValueItem>,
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
                        memoryBlocks.add(
                            MemoryBlock(
                                label = "S$sector / B$blockIndex",
                                hex = data.toHex(),
                                ascii = data.toAsciiSafe()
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

            if (lockedSectors > 0) {
                warnings.add("$lockedSectors of ${mfc.sectorCount} MIFARE sectors are protected with non-default keys ($readableSectors readable).")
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
        memoryBlocks: MutableList<MemoryBlock>,
        warnings: MutableList<String>
    ) {
        try {
            mfu.connect()
            val typeStr = when (mfu.type) {
                MifareUltralight.TYPE_ULTRALIGHT -> "Ultralight"
                MifareUltralight.TYPE_ULTRALIGHT_C -> "Ultralight C"
                else -> "Unknown"
            }
            properties.add(KeyValueItem("MIFARE Type", "MIFARE $typeStr"))

            // Read up to 48 pages in 4-page (16-byte) chunks, stopping gracefully at end of tag
            var page = 0
            while (page < 48) {
                try {
                    val chunk = mfu.readPages(page)
                    for (sub in 0 until 4) {
                        val offset = sub * 4
                        if (offset + 4 <= chunk.size) {
                            val pageBytes = chunk.copyOfRange(offset, offset + 4)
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
        } catch (e: IOException) {
            warnings.add("MIFARE Ultralight read error: ${e.message ?: "tag lost"}")
        } finally {
            safeClose { mfu.close() }
        }
    }

    private fun readNfcVBlocks(
        nfcV: NfcV,
        properties: MutableList<KeyValueItem>,
        memoryBlocks: MutableList<MemoryBlock>,
        warnings: MutableList<String>
    ) {
        try {
            nfcV.connect()
            // Read first 16 blocks safely via ISO 15693 Read Single Block (0x20)
            var readCount = 0
            for (block in 0 until 16) {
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
        uidHex: String
    ): Triple<String, String, String?> {
        if (emvInfo != null) {
            val title = emvInfo.primaryLabel.ifBlank { emvInfo.detectedScheme }
            val highlight = emvInfo.balances.firstOrNull()?.let { "${it.label}: ${it.amount}" }
                ?: emvInfo.maskedPan
            return Triple(title, "EMV / Smart Card", highlight)
        }
        if (ndefRecords.isNotEmpty()) {
            val first = ndefRecords.first()
            val title = first.summary
            val highlight = first.payloadText.takeIf { it.isNotBlank() }?.take(80)
            return Triple(title, "NDEF Tag", highlight)
        }
        val category = when {
            techList.contains("MifareClassic") -> "MIFARE Classic"
            techList.contains("MifareUltralight") -> "MIFARE Ultralight"
            techList.contains("NfcF") -> "FeliCa (NfcF)"
            techList.contains("NfcV") -> "ISO 15693 (NfcV)"
            techList.contains("IsoDep") -> "ISO-DEP Smart Card"
            techList.contains("NfcB") -> "ISO 14443-3B"
            techList.contains("NfcA") -> "ISO 14443-3A"
            else -> "NFC Tag"
        }
        return Triple(category, category, "UID: $uidHex")
    }

    private inline fun safeClose(action: () -> Unit) {
        try {
            action()
        } catch (_: Exception) {
        }
    }
}
