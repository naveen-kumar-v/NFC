package com.nfc.inspector.nfc

import com.nfc.inspector.nfc.HexUtils.toHex

data class BerTlvNode(
    val tag: String,
    val value: ByteArray,
    val isConstructed: Boolean,
    val children: List<BerTlvNode> = emptyList()
) {
    fun valueHex(separator: String = ""): String = value.toHex(separator)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BerTlvNode) return false
        return tag == other.tag && value.contentEquals(other.value) &&
            isConstructed == other.isConstructed && children == other.children
    }

    override fun hashCode(): Int {
        var result = tag.hashCode()
        result = 31 * result + value.contentHashCode()
        result = 31 * result + isConstructed.hashCode()
        result = 31 * result + children.hashCode()
        return result
    }
}

object BerTlvParser {

    fun parse(data: ByteArray, startIndex: Int = 0, endIndex: Int = data.size): List<BerTlvNode> {
        val nodes = mutableListOf<BerTlvNode>()
        var index = startIndex

        while (index < endIndex) {
            // Skip padding bytes (0x00 or 0xFF)
            val firstByte = data[index].toInt() and 0xFF
            if (firstByte == 0x00 || firstByte == 0xFF) {
                index++
                continue
            }

            // Parse tag
            val tagStart = index
            val isConstructed = (firstByte and 0x20) != 0
            index++
            if ((firstByte and 0x1F) == 0x1F) {
                while (index < endIndex) {
                    val b = data[index].toInt() and 0xFF
                    index++
                    if ((b and 0x80) == 0) break
                }
            }
            if (index > endIndex) break
            val tag = data.copyOfRange(tagStart, index).toHex("")

            // Parse length
            if (index >= endIndex) break
            val lenByte = data[index].toInt() and 0xFF
            index++
            val length: Int
            if ((lenByte and 0x80) == 0) {
                length = lenByte
            } else {
                val numLenBytes = lenByte and 0x7F
                if (numLenBytes == 0 || index + numLenBytes > endIndex || numLenBytes > 4) break
                var calc = 0
                for (i in 0 until numLenBytes) {
                    calc = (calc shl 8) or (data[index + i].toInt() and 0xFF)
                }
                index += numLenBytes
                length = calc
            }

            if (length < 0 || index + length > endIndex) break
            val value = data.copyOfRange(index, index + length)
            index += length

            val children = if (isConstructed) {
                parse(value, 0, value.size)
            } else {
                emptyList()
            }

            nodes.add(BerTlvNode(tag = tag, value = value, isConstructed = isConstructed, children = children))
        }

        return nodes
    }

    fun flatten(nodes: List<BerTlvNode>): Map<String, ByteArray> {
        val map = LinkedHashMap<String, ByteArray>()
        fun visit(list: List<BerTlvNode>) {
            for (node in list) {
                if (!node.isConstructed && !map.containsKey(node.tag)) {
                    map[node.tag] = node.value
                }
                if (node.children.isNotEmpty()) {
                    visit(node.children)
                }
            }
        }
        visit(nodes)
        return map
    }

    fun findAll(nodes: List<BerTlvNode>, targetTag: String): List<BerTlvNode> {
        val upper = targetTag.uppercase()
        val result = mutableListOf<BerTlvNode>()
        fun visit(list: List<BerTlvNode>) {
            for (node in list) {
                if (node.tag.equals(upper, ignoreCase = true)) {
                    result.add(node)
                }
                if (node.children.isNotEmpty()) {
                    visit(node.children)
                }
            }
        }
        visit(nodes)
        return result
    }

    /**
     * Parses DOL (e.g., PDOL 9F38 or Log Format 9F4F) into (tag, byteLength) pairs.
     */
    fun parseDol(dolBytes: ByteArray): List<Pair<String, Int>> {
        val entries = mutableListOf<Pair<String, Int>>()
        var index = 0
        while (index < dolBytes.size) {
            val tagStart = index
            val first = dolBytes[index].toInt() and 0xFF
            index++
            if ((first and 0x1F) == 0x1F) {
                while (index < dolBytes.size) {
                    val b = dolBytes[index].toInt() and 0xFF
                    index++
                    if ((b and 0x80) == 0) break
                }
            }
            if (index >= dolBytes.size) break
            val tag = dolBytes.copyOfRange(tagStart, index).toHex("")
            val len = dolBytes[index].toInt() and 0xFF
            index++
            entries.add(tag to len)
        }
        return entries
    }
}
