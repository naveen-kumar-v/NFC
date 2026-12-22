package com.nfc.inspector.data

import android.content.Context
import com.nfc.inspector.nfc.ApduExchange
import com.nfc.inspector.nfc.EmvApplicationInfo
import com.nfc.inspector.nfc.EmvBalanceItem
import com.nfc.inspector.nfc.EmvCardInfo
import com.nfc.inspector.nfc.EmvTransactionEntry
import com.nfc.inspector.nfc.KeyValueItem
import com.nfc.inspector.nfc.MemoryBlock
import com.nfc.inspector.nfc.NdefRecordInfo
import com.nfc.inspector.nfc.NfcScanResult
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class ScanHistoryStore(context: Context) {

    private val file = File(context.filesDir, "scan_history.json")
    private val maxEntries = 50

    fun loadAll(): List<NfcScanResult> {
        if (!file.exists()) return emptyList()
        return try {
            val arr = JSONArray(file.readText())
            (0 until arr.length()).mapNotNull { idx ->
                runCatching { fromJson(arr.getJSONObject(idx)) }.getOrNull()
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveAll(items: List<NfcScanResult>) {
        val arr = JSONArray()
        items.take(maxEntries).forEach { arr.put(toJson(it)) }
        file.writeText(arr.toString())
    }

    private fun toJson(r: NfcScanResult): JSONObject = JSONObject().apply {
        put("id", r.id)
        put("timestampMs", r.timestampMs)
        put("uidHex", r.uidHex)
        put("title", r.title)
        put("category", r.category)
        put("primaryHighlight", r.primaryHighlight ?: JSONObject.NULL)
        put("techList", JSONArray(r.techList))
        put("properties", JSONArray().apply {
            r.properties.forEach { put(JSONObject().put("k", it.key).put("v", it.value)) }
        })
        put("ndefRecords", JSONArray().apply {
            r.ndefRecords.forEach {
                put(
                    JSONObject()
                        .put("tnf", it.tnf)
                        .put("type", it.type)
                        .put("summary", it.summary)
                        .put("payloadText", it.payloadText)
                        .put("payloadHex", it.payloadHex)
                )
            }
        })
        r.emvInfo?.let { emv ->
            put("emvInfo", JSONObject().apply {
                put("detectedScheme", emv.detectedScheme)
                put("primaryLabel", emv.primaryLabel)
                put("maskedPan", emv.maskedPan ?: JSONObject.NULL)
                put("expiryDate", emv.expiryDate ?: JSONObject.NULL)
                put("cardholderName", emv.cardholderName ?: JSONObject.NULL)
                put("atc", emv.atc ?: JSONObject.NULL)
                put("pinTryCounter", emv.pinTryCounter ?: JSONObject.NULL)
                put("effectiveDate", emv.effectiveDate ?: JSONObject.NULL)
                put("ncmcVersion", emv.ncmcVersion ?: JSONObject.NULL)
                put("cardLanguage", emv.cardLanguage ?: JSONObject.NULL)
                put("extraDetails", JSONArray().apply {
                    emv.extraDetails.forEach { put(JSONObject().put("k", it.key).put("v", it.value)) }
                })
                put("notes", JSONArray(emv.notes))
                put("applications", JSONArray().apply {
                    emv.applications.forEach {
                        put(
                            JSONObject()
                                .put("aid", it.aid)
                                .put("label", it.label)
                                .put("preferredName", it.preferredName)
                                .put("priority", it.priority)
                        )
                    }
                })
                put("balances", JSONArray().apply {
                    emv.balances.forEach {
                        put(JSONObject().put("label", it.label).put("amount", it.amount).put("tag", it.tag))
                    }
                })
                put("transactions", JSONArray().apply {
                    emv.transactions.forEach {
                        put(
                            JSONObject()
                                .put("date", it.date)
                                .put("time", it.time)
                                .put("amount", it.amount)
                                .put("currency", it.currency)
                                .put("txnType", it.txnType)
                                .put("rawHex", it.rawHex)
                                .put("balanceAfter", it.balanceAfter ?: JSONObject.NULL)
                                .put("details", it.details ?: JSONObject.NULL)
                        )
                    }
                })
            })
        }
        put("detectedValues", JSONArray().apply {
            r.detectedValues.forEach { put(JSONObject().put("k", it.key).put("v", it.value)) }
        })
        put("memoryBlocks", JSONArray().apply {
            r.memoryBlocks.forEach {
                put(
                    JSONObject()
                        .put("label", it.label)
                        .put("hex", it.hex)
                        .put("ascii", it.ascii)
                        .put("isLocked", it.isLocked)
                )
            }
        })
        put("apduLog", JSONArray().apply {
            r.apduLog.forEach {
                put(
                    JSONObject()
                        .put("description", it.description)
                        .put("commandHex", it.commandHex)
                        .put("responseHex", it.responseHex)
                        .put("statusWord", it.statusWord)
                        .put("statusMeaning", it.statusMeaning)
                )
            }
        })
        put("warnings", JSONArray(r.warnings))
    }

    private fun fromJson(o: JSONObject): NfcScanResult {
        val techList = o.optJSONArray("techList").toStringList()
        val warnings = o.optJSONArray("warnings").toStringList()

        val properties = o.optJSONArray("properties").mapObjects {
            KeyValueItem(it.optString("k"), it.optString("v"))
        }

        val ndefRecords = o.optJSONArray("ndefRecords").mapObjects {
            NdefRecordInfo(
                tnf = it.optString("tnf"),
                type = it.optString("type"),
                summary = it.optString("summary"),
                payloadText = it.optString("payloadText"),
                payloadHex = it.optString("payloadHex")
            )
        }

        val emvInfo = o.optJSONObject("emvInfo")?.let { e ->
            EmvCardInfo(
                detectedScheme = e.optString("detectedScheme"),
                applications = e.optJSONArray("applications").mapObjects {
                    EmvApplicationInfo(
                        aid = it.optString("aid"),
                        label = it.optString("label"),
                        preferredName = it.optString("preferredName"),
                        priority = it.optString("priority")
                    )
                },
                primaryLabel = e.optString("primaryLabel"),
                maskedPan = e.optNullableString("maskedPan"),
                expiryDate = e.optNullableString("expiryDate"),
                cardholderName = e.optNullableString("cardholderName"),
                balances = e.optJSONArray("balances").mapObjects {
                    EmvBalanceItem(
                        label = it.optString("label"),
                        amount = it.optString("amount"),
                        tag = it.optString("tag")
                    )
                },
                atc = e.optNullableString("atc"),
                pinTryCounter = e.optNullableString("pinTryCounter"),
                transactions = e.optJSONArray("transactions").mapObjects {
                    EmvTransactionEntry(
                        date = it.optString("date"),
                        time = it.optString("time"),
                        amount = it.optString("amount"),
                        currency = it.optString("currency"),
                        txnType = it.optString("txnType"),
                        rawHex = it.optString("rawHex"),
                        balanceAfter = it.optNullableString("balanceAfter"),
                        details = it.optNullableString("details")
                    )
                },
                notes = e.optJSONArray("notes").toStringList(),
                effectiveDate = e.optNullableString("effectiveDate"),
                ncmcVersion = e.optNullableString("ncmcVersion"),
                cardLanguage = e.optNullableString("cardLanguage"),
                extraDetails = e.optJSONArray("extraDetails").mapObjects {
                    KeyValueItem(it.optString("k"), it.optString("v"))
                }
            )
        }

        val detectedValues = o.optJSONArray("detectedValues").mapObjects {
            KeyValueItem(it.optString("k"), it.optString("v"))
        }

        val memoryBlocks = o.optJSONArray("memoryBlocks").mapObjects {
            MemoryBlock(
                label = it.optString("label"),
                hex = it.optString("hex"),
                ascii = it.optString("ascii"),
                isLocked = it.optBoolean("isLocked", false)
            )
        }

        val apduLog = o.optJSONArray("apduLog").mapObjects {
            ApduExchange(
                description = it.optString("description"),
                commandHex = it.optString("commandHex"),
                responseHex = it.optString("responseHex"),
                statusWord = it.optString("statusWord"),
                statusMeaning = it.optString("statusMeaning")
            )
        }

        return NfcScanResult(
            id = o.getString("id"),
            timestampMs = o.getLong("timestampMs"),
            uidHex = o.optString("uidHex"),
            title = o.optString("title"),
            category = o.optString("category"),
            primaryHighlight = o.optNullableString("primaryHighlight"),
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

    private fun JSONObject.optNullableString(name: String): String? =
        if (isNull(name) || !has(name)) null else optString(name).takeIf { it.isNotBlank() }

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return (0 until length()).map { optString(it) }
    }

    private fun <T> JSONArray?.mapObjects(transform: (JSONObject) -> T): List<T> {
        if (this == null) return emptyList()
        return (0 until length()).map { transform(getJSONObject(it)) }
    }
}
