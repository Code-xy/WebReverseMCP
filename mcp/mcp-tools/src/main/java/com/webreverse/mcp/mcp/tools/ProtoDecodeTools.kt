package com.webreverse.mcp.mcp.tools

import com.webreverse.mcp.core.common.permission.PermissionScope
import com.webreverse.mcp.core.common.permission.RiskLevel
import com.webreverse.mcp.core.mcp.McpTool
import com.webreverse.mcp.core.mcp.McpToolResult
import com.webreverse.mcp.core.mcp.ToolCategory
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import java.util.Base64

/**
 * protobuf / gRPC-Web 免 schema 解码。
 *
 * 背景：抓包时 `application/grpc`、`application/x-protobuf`、`application/grpc-web+proto`
 * 的响应体是二进制，原本只能看到裸字节；而多数场景拿不到 .proto。
 * 本工具按 protobuf wire format 直接解出「字段号 + wire type + 值」的字段树，
 * 并把 length-delimited 字段自动区分为 string / 嵌套 message / bytes。
 *
 * 支持：
 * - 输入 hex 或 base64（自识别，也可显式指定）
 * - 裸 message 与 gRPC-Web 帧（5 字节头：flags + big-endian 长度），可多帧自动拆分
 * - 递归解析嵌套 message（深度上限），防止恶意输入导致爆栈
 *
 * 典型用法：`network.get_response_body` 拿 base64 → 丢给本工具。
 */
object ProtoDecodeTools {

    private const val MAX_DEPTH = 8
    private const val MAX_FIELDS_PER_MSG = 500
    private const val MAX_PREVIEW = 200

    /** protobuf wire type */
    private const val W_VARINT = 0
    private const val W_FIXED64 = 1
    private const val W_LEN = 2
    private const val W_START_GROUP = 3
    private const val W_END_GROUP = 4
    private const val W_FIXED32 = 5

    private class ProtoException(msg: String) : Exception(msg)

    private class Reader(val buf: ByteArray, var pos: Int, val end: Int) {
        fun remaining(): Int = end - pos

        fun varint(): Long {
            var result = 0L
            var shift = 0
            while (pos < end && shift <= 63) {
                val x = buf[pos++].toInt() and 0xFF
                result = result or ((x and 0x7F).toLong() shl shift)
                if (x and 0x80 == 0) return result
                shift += 7
            }
            throw ProtoException("varint 越界或截断 @$pos")
        }

        fun take(n: Int): ByteArray {
            if (n < 0 || pos + n > end) throw ProtoException("长度越界 len=$n @$pos")
            val out = buf.copyOfRange(pos, pos + n)
            pos += n
            return out
        }
    }

    private fun hexToBytes(s: String): ByteArray? {
        val clean = s.replace(Regex("[^0-9a-fA-F]"), "")
        if (clean.length < 2 || clean.length % 2 != 0) return null
        return try {
            ByteArray(clean.length / 2) { i ->
                ((Character.digit(clean[i * 2], 16) shl 4) or Character.digit(clean[i * 2 + 1], 16)).toByte()
            }
        } catch (e: Exception) {
            null
        }
    }

    private fun looksLikeHex(s: String): Boolean {
        val t = s.trim()
        if (t.length < 4 || t.length % 2 != 0) return false
        return t.all { it.isDigit() || (it in 'a'..'f') || (it in 'A'..'F') }
    }

    private fun decodeInput(raw: String, encoding: String): ByteArray {
        val text = raw.trim()
        return when (encoding.lowercase()) {
            "hex" -> hexToBytes(text) ?: throw ProtoException("hex 解析失败")
            "base64" -> try {
                Base64.getDecoder().decode(text)
            } catch (e: Exception) {
                Base64.getUrlDecoder().decode(text)
            }
            "raw" -> text.toByteArray(Charsets.ISO_8859_1)
            else -> {
                // auto：优先按 hex（纯 hex 字符且长度为偶）；否则 base64
                if (looksLikeHex(text)) hexToBytes(text) ?: text.toByteArray(Charsets.ISO_8859_1)
                else {
                    try {
                        Base64.getDecoder().decode(text)
                    } catch (e: Exception) {
                        try {
                            Base64.getUrlDecoder().decode(text)
                        } catch (e2: Exception) {
                            text.toByteArray(Charsets.ISO_8859_1)
                        }
                    }
                }
            }
        }
    }

    private fun tryUtf8(b: ByteArray): String? {
        if (b.isEmpty()) return ""
        var printable = 0
        var i = 0
        while (i < b.size) {
            val c = b[i]
            when {
                c.toInt() in 0x20..0x7E -> { printable++; i++ }
                c.toInt() == 0x09 || c.toInt() == 0x0A || c.toInt() == 0x0D -> { printable++; i++ }
                else -> {
                    // 尝试解码 UTF-8 多字节序列（中文等）
                    val n = when {
                        c.toInt() and 0xE0 == 0xC0 -> 2
                        c.toInt() and 0xF0 == 0xE0 -> 3
                        c.toInt() and 0xF8 == 0xF0 -> 4
                        else -> return null
                    }
                    if (i + n > b.size) return null
                    for (k in 1 until n) {
                        if (b[i + k].toInt() and 0xC0 != 0x80) return null
                    }
                    printable += 1
                    i += n
                }
            }
        }
        val ratio = printable.toDouble() / b.size
        if (ratio < 0.9) return null
        return runCatching { String(b, Charsets.UTF_8) }.getOrNull()
    }

    private fun base64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)

    private fun fieldEntry(number: Int, wire: String, value: JsonElement): JsonElement = buildJsonObject {
        put("field", number)
        put("wire", wire)
        put("value", value)
    }

    /** 解析单条 message（[start, end) 区间），返回字段列表 */
    private fun parseMessage(buf: ByteArray, start: Int, end: Int, depth: Int): MutableList<JsonElement> {
        if (depth > MAX_DEPTH) throw ProtoException("嵌套深度超过 $MAX_DEPTH")
        val out = mutableListOf<JsonElement>()
        val r = Reader(buf, start, end)
        var count = 0
        while (r.pos < end) {
            if (++count > MAX_FIELDS_PER_MSG) throw ProtoException("字段数超过 $MAX_FIELDS_PER_MSG")
            val key = r.varint()
            val fieldNo = (key ushr 3).toInt()
            val wire = (key and 0x7L).toInt()
            if (fieldNo <= 0) throw ProtoException("非法字段号 $fieldNo @${r.pos}")
            when (wire) {
                W_VARINT -> {
                    val v = r.varint()
                    out.add(fieldEntry(fieldNo, "varint", JsonPrimitive(v)))
                }

                W_FIXED64 -> {
                    val raw = r.take(8)
                    var l = 0L
                    for (i in 7 downTo 0) l = (l shl 8) or (raw[i].toLong() and 0xFF)
                    val asDouble = Double.fromBits(l)
                    out.add(
                        fieldEntry(
                            fieldNo, "fixed64",
                            buildJsonObject {
                                put("raw", l)
                                put("double", asDouble)
                            },
                        ),
                    )
                }

                W_FIXED32 -> {
                    val raw = r.take(4)
                    var i32 = 0
                    for (i in 3 downTo 0) i32 = (i32 shl 8) or (raw[i].toInt() and 0xFF)
                    val asFloat = Float.fromBits(i32)
                    out.add(
                        fieldEntry(
                            fieldNo, "fixed32",
                            buildJsonObject {
                                put("raw", i32)
                                put("float", asFloat.toDouble())
                            },
                        ),
                    )
                }

                W_LEN -> {
                    val len = r.varint()
                    if (len < 0 || len > r.remaining().toLong()) throw ProtoException("长度越界 len=$len")
                    val raw = r.take(len.toInt())
                    val s = tryUtf8(raw)
                    if (s != null && raw.isNotEmpty()) {
                        out.add(
                            fieldEntry(
                                fieldNo, "string",
                                JsonPrimitive(if (s.length > MAX_PREVIEW) s.take(MAX_PREVIEW) + "…" else s),
                            ),
                        )
                    } else {
                        // 尝试当嵌套 message
                        val nested = runCatching { parseMessage(raw, 0, raw.size, depth + 1) }.getOrNull()
                        if (nested != null && nested.isNotEmpty()) {
                            out.add(fieldEntry(fieldNo, "message", JsonArray(nested)))
                        } else {
                            out.add(
                                fieldEntry(
                                    fieldNo, "bytes",
                                    buildJsonObject {
                                        put("len", raw.size)
                                        put("base64", base64(raw))
                                    },
                                ),
                            )
                        }
                    }
                }

                W_START_GROUP, W_END_GROUP -> throw ProtoException("不支持 group（已弃用 wire type）")

                else -> throw ProtoException("未知 wire type $wire")
            }
        }
        return out
    }

    /** 拆分 gRPC-Web 帧；返回 (flags, payload) 列表；不像帧则返回 null */
    private fun trySplitGrpcWeb(buf: ByteArray): List<Pair<Int, ByteArray>>? {
        if (buf.size < 5) return null
        val frames = mutableListOf<Pair<Int, ByteArray>>()
        var p = 0
        while (p + 5 <= buf.size) {
            val flag = buf[p].toInt() and 0xFF
            if (flag != 0x00 && flag != 0x01 && flag != 0x80 && flag != 0x81) return null
            var len = 0
            for (i in 1..4) len = (len shl 8) or (buf[p + i].toInt() and 0xFF)
            if (len < 0 || p + 5 + len > buf.size) return null
            frames.add(flag to buf.copyOfRange(p + 5, p + 5 + len))
            p += 5 + len
        }
        return if (p == buf.size && frames.isNotEmpty()) frames else null
    }

    fun all(deps: ToolDependencies): List<McpTool> {
        val f = ToolFactory(deps)
        return listOf(
            f.tool(
                "network.decode_proto",
                "protobuf / gRPC-Web 免 schema 解码：把抓到的二进制（hex 或 base64）解析成字段树" +
                    "（field number + wire type + 值），length-delimited 字段自动区分 string / 嵌套 message / bytes；" +
                    "自动识别并拆分 gRPC-Web 帧（flags + 长度）。不需要 .proto 文件。" +
                    "用法：先 network.get_response_body 取 base64，再调本工具。",
                ToolCategory.NETWORK,
                PermissionScope.READ_NETWORK,
                RiskLevel.LOW,
                inputSchema = buildJsonObject {
                    put("type", "object")
                    putJsonObject("properties") {
                        putJsonObject("data") {
                            put("type", "string")
                            put("description", "二进制数据的 hex 或 base64 文本")
                        }
                        putJsonObject("encoding") {
                            put("type", "string")
                            put("description", "data 的编码：auto（默认）/ hex / base64 / raw")
                        }
                        putJsonObject("mode") {
                            put("type", "string")
                            put("description", "auto（默认，自动判断 gRPC-Web 帧）/ message（裸 protobuf）/ grpc_web（强制按帧拆）")
                        }
                        putJsonObject("maxDepth") {
                            put("type", "integer")
                            put("description", "嵌套解析深度上限（默认 8）")
                        }
                    }
                    put(
                        "required",
                        JsonArray(listOf(JsonPrimitive("data"))),
                    )
                },
                capabilities = "network,protobuf,grpc-web,decode",
                cost = 1,
                reliability = 95,
            ) { args ->
                val dataText = ToolArgs.str(args, "data")
                if (dataText.isBlank()) {
                    return@tool McpToolResult.error(
                        "NO_DATA",
                        "缺少 data 参数（hex 或 base64）。可先调 network.get_response_body 获取。",
                    )
                }
                val encoding = ToolArgs.str(args, "encoding", "auto")
                val mode = ToolArgs.str(args, "mode", "auto")

                val bytes = try {
                    decodeInput(dataText, encoding)
                } catch (e: Exception) {
                    return@tool McpToolResult.error("BAD_INPUT", "输入解码失败: ${e.message}")
                }
                if (bytes.isEmpty()) {
                    return@tool McpToolResult.error("EMPTY", "解码后为空")
                }

                // 帧拆分判定
                val frames: List<Pair<Int, ByteArray>>? = when (mode.lowercase()) {
                    "grpc_web" -> trySplitGrpcWeb(bytes)
                    "message" -> null
                    else -> trySplitGrpcWeb(bytes)
                }

                val json = buildJsonObject {
                    put("inputBytes", bytes.size)
                    put("encoding", encoding)
                    put("mode", mode)

                    if (frames != null) {
                        put("container", "grpc-web")
                        put("frameCount", frames.size)
                        put(
                            "frames",
                            JsonArray(
                                frames.mapIndexed { idx, (flag, payload) ->
                                    buildJsonObject {
                                        put("index", idx)
                                        put(
                                            "flags", flag,
                                        )
                                        put(
                                            "flagsMeaning",
                                            when (flag) {
                                                0x00 -> "data"
                                                0x01 -> "data(compressed)"
                                                0x80 -> "trailer"
                                                else -> "unknown"
                                            },
                                        )
                                        put("length", payload.size)
                                        val fields = runCatching {
                                            parseMessage(payload, 0, payload.size, 0)
                                        }.getOrNull()
                                        if (fields != null) {
                                            put("fields", JsonArray(fields))
                                        } else {
                                            put("hex", payload.joinToString("") { "%02x".format(it.toInt() and 0xFF) }.take(400))
                                        }
                                    }
                                },
                            ),
                        )
                    } else {
                        put("container", "protobuf-message")
                        val fields = runCatching { parseMessage(bytes, 0, bytes.size, 0) }
                        if (fields.isSuccess) {
                            put("fieldCount", fields.getOrThrow().size)
                            put("fields", JsonArray(fields.getOrThrow()))
                        } else {
                            val msg = fields.exceptionOrNull()?.message ?: "unknown"
                            put(
                                "hexPreview",
                                bytes.take(64).joinToString("") { "%02x".format(it.toInt() and 0xFF) },
                            )
                            return@tool McpToolResult.error(
                                "DECODE_FAILED",
                                "不是合法 protobuf 或 gRPC-Web 帧：$msg；hexPreview 已附在 structuredContent",
                            )
                        }
                    }
                }
                McpToolResult.json(json)
            },
        )
    }
}
