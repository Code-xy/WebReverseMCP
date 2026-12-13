package com.webreverse.mcp.mcp.tools

import com.webreverse.mcp.core.common.permission.PermissionScope
import com.webreverse.mcp.core.common.permission.RiskLevel
import com.webreverse.mcp.core.mcp.McpTool
import com.webreverse.mcp.core.mcp.McpToolResult
import com.webreverse.mcp.core.mcp.ToolCategory
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Base64

/**
 * WebSocket 协议结构推断。
 *
 * 背景：抓到的 ws 流量通常是一堆裸帧，看不出"这条握手、这条是心跳、这条是业务数据、
 * 业务数据里的字段有哪些"。本工具对一组帧做结构性归纳：
 *
 * - JSON 帧 → 递归展开字段路径（如 `data.list[].id`），统计出现次数与值类型
 * - 二进制帧 → 按长度分布聚类，识别定长头（前 N 字节恒定）与变长尾
 * - 心跳帧 → 出现 ≥3 次且内容完全相同的帧
 * - 握手/认证帧 → 首次出现且只出现一次的帧（候选）
 *
 * 输入是纯文本，每行一帧；可用 `>`（发送）/ `<`（接收）标注方向。
 */
object WsInferenceTools {

    private const val MAX_FRAMES = 3000
    private const val MAX_LINE = 200_000
    private const val MAX_FIELD_PATHS = 400

    private class Frame(
        val index: Int,
        val dir: String,
        val raw: String,
        val isJson: Boolean,
        val json: JsonElement?,
        val bytes: ByteArray?,
    )

    private fun hexToBytes(s: String): ByteArray? {
        val clean = s.replace(Regex("[^0-9a-fA-F]"), "")
        if (clean.length < 2 || clean.length % 2 != 0) return null
        return runCatching {
            ByteArray(clean.length / 2) { i ->
                ((Character.digit(clean[i * 2], 16) shl 4) or Character.digit(clean[i * 2 + 1], 16)).toByte()
            }
        }.getOrNull()
    }

    private fun looksHex(s: String): Boolean {
        val t = s.trim()
        return t.length >= 4 && t.length % 2 == 0 && t.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }
    }

    private fun collectPaths(el: JsonElement, prefix: String, acc: MutableMap<String, Int>, depth: Int) {
        if (depth > 6 || acc.size > MAX_FIELD_PATHS) return
        when (el) {
            is JsonObject -> el.entries.forEach { (k, v) ->
                val path = if (prefix.isEmpty()) k else "$prefix.$k"
                acc[path] = (acc[path] ?: 0) + 1
                collectPaths(v, path, acc, depth + 1)
            }
            is JsonArray -> {
                val path = if (prefix.isEmpty()) "[]" else "$prefix[]"
                acc[path] = (acc[path] ?: 0) + 1
                el.take(20).forEach { collectPaths(it, path.trimEnd('[', ']'), acc, depth + 1) }
            }
            else -> Unit
        }
    }

    private fun typeName(el: JsonElement): String = when (el) {
        is JsonObject -> "object"
        is JsonArray -> "array"
        is JsonPrimitive -> when {
            el.isString -> "string"
            el.content == "true" || el.content == "false" -> "boolean"
            el.content.toDoubleOrNull() != null -> "number"
            else -> "unknown"
        }
        else -> "unknown"
    }

    fun all(deps: ToolDependencies): List<McpTool> {
        val f = ToolFactory(deps)
        return listOf(
            f.tool(
                "network.ws_infer",
                "WebSocket 协议结构推断：对一组 ws 帧做归纳 —— JSON 帧递归还原字段路径（含出现次数与类型）、" +
                    "二进制帧按长度聚类并识别恒定头部、识别心跳帧（重复 ≥3 次）与握手/认证帧（仅出现一次）。" +
                    "输入 frames：每行一帧（可选 '>' 发送 / '<' 接收 前缀）；JSON 直接写，二进制用 base64 或 hex。",
                ToolCategory.NETWORK,
                PermissionScope.READ_NETWORK,
                RiskLevel.LOW,
                inputSchema = Schemas.objectSchema(
                    "frames" to Schemas.strSchema("帧文本，每行一帧；可选 '>'/'<' 方向前缀"),
                    "encoding" to Schemas.strSchema("二进制帧编码：auto（默认）/ base64 / hex"),
                ),
                capabilities = "network,websocket,protocol-inference",
                cost = 2,
                reliability = 85,
            ) { args ->
                val text = ToolArgs.str(args, "frames")
                if (text.isBlank()) {
                    return@tool McpToolResult.error("NO_FRAMES", "缺少 frames（每行一帧）")
                }
                val encoding = ToolArgs.str(args, "encoding", "auto")
                val jsonParser = Json { ignoreUnknownKeys = true; isLenient = true }

                val lines = text.lines()
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .take(MAX_FRAMES)

                val frames = ArrayList<Frame>(lines.size)
                val pathCount = LinkedHashMap<String, Int>()
                val pathTypes = LinkedHashMap<String, MutableSet<String>>()
                val lenBuckets = LinkedHashMap<Int, Int>()
                val repeatCount = LinkedHashMap<String, Int>()
                var jsonCount = 0
                var binaryCount = 0
                var textCount = 0

                lines.forEachIndexed { i, line ->
                    var body = line
                    var dir = "?"
                    if (body.startsWith(">") || body.startsWith("<")) {
                        dir = body.substring(0, 1)
                        body = body.substring(1).trim()
                    }
                    if (body.length > MAX_LINE) body = body.take(MAX_LINE)

                    repeatCount[body] = (repeatCount[body] ?: 0) + 1

                    val parsed = runCatching { jsonParser.parseToJsonElement(body) }.getOrNull()
                    if (parsed != null && (parsed is JsonObject || parsed is JsonArray)) {
                        jsonCount++
                        collectPaths(parsed, "", pathCount, 0)
                        walkTypes(parsed, "", pathTypes, 0)
                        frames.add(Frame(i, dir, body, true, parsed, null))
                    } else {
                        val bytes: ByteArray? = when (encoding.lowercase()) {
                            "hex" -> hexToBytes(body)
                            "base64" -> runCatching { Base64.getDecoder().decode(body) }.getOrNull()
                            else -> if (looksHex(body)) hexToBytes(body)
                            else runCatching { Base64.getDecoder().decode(body) }.getOrNull()
                        }
                        if (bytes != null && bytes.isNotEmpty()) {
                            binaryCount++
                            lenBuckets[bytes.size] = (lenBuckets[bytes.size] ?: 0) + 1
                            frames.add(Frame(i, dir, body, false, null, bytes))
                        } else {
                            textCount++
                            frames.add(Frame(i, dir, body, false, null, null))
                        }
                    }
                }

                val heartbeats = repeatCount.entries
                    .filter { it.value >= 3 }
                    .sortedByDescending { it.value }
                    .take(8)
                    .map { it.key.take(120) to it.value }

                val oneShot = repeatCount.entries
                    .filter { it.value == 1 }
                    .take(8)
                    .map { it.key.take(120) }

                // 二进制定长头推断：同长度帧集合里，逐字节统计取值是否恒定
                val stablePrefix = LinkedHashMap<Int, Int>()
                frames.filter { it.bytes != null }.groupBy { it.bytes!!.size }.forEach { (len, group) ->
                    if (group.size >= 3) {
                        val b0 = group.first().bytes!!
                        var stable = 0
                        while (stable < len && group.all { it.bytes!![stable] == b0[stable] }) stable++
                        if (stable > 0) stablePrefix[len] = stable
                    }
                }

                McpToolResult.json(
                    buildJsonObject {
                        put("frameCount", frames.size)
                        put("jsonFrames", jsonCount)
                        put("binaryFrames", binaryCount)
                        put("plainTextFrames", textCount)
                        put(
                            "schema",
                            JsonArray(
                                pathCount.entries.sortedByDescending { it.value }.take(MAX_FIELD_PATHS).map { (k, v) ->
                                    buildJsonObject {
                                        put("path", k)
                                        put("count", v)
                                        put(
                                            "types",
                                            JsonArray(
                                                (pathTypes[k] ?: emptySet<String>()).map { JsonPrimitive(it) },
                                            ),
                                        )
                                    }
                                },
                            ),
                        )
                        put(
                            "binaryLengthDistribution",
                            JsonArray(
                                lenBuckets.entries.sortedByDescending { it.value }.take(20).map { (len, cnt) ->
                                    buildJsonObject {
                                        put("len", len)
                                        put("count", cnt)
                                        put("stablePrefixBytes", stablePrefix[len] ?: 0)
                                    }
                                },
                            ),
                        )
                        put(
                            "heartbeatCandidates",
                            JsonArray(
                                heartbeats.map { (payload, cnt) ->
                                    buildJsonObject {
                                        put("payload", payload)
                                        put("count", cnt)
                                    }
                                },
                            ),
                        )
                        put(
                            "oneShotCandidates",
                            JsonArray(oneShot.map { JsonPrimitive(it) }),
                        )
                        put(
                            "hint",
                            "schema 里出现次数高且类型稳定的路径 = 核心业务字段；" +
                                "binaryLengthDistribution 中 stablePrefixBytes>0 说明该长度帧有恒定头（可能是消息类型/长度/序号）；" +
                                "heartbeatCandidates 是保活帧，可安全忽略。",
                        )
                    },
                )
            },
        )
    }

    private fun walkTypes(
        el: JsonElement,
        prefix: String,
        acc: MutableMap<String, MutableSet<String>>,
        depth: Int,
    ) {
        if (depth > 6 || acc.size > MAX_FIELD_PATHS) return
        when (el) {
            is JsonObject -> el.entries.forEach { (k, v) ->
                val path = if (prefix.isEmpty()) k else "$prefix.$k"
                acc.getOrPut(path) { mutableSetOf() }.add(typeName(v))
                walkTypes(v, path, acc, depth + 1)
            }
            is JsonArray -> el.take(20).forEach { walkTypes(it, prefix, acc, depth + 1) }
            else -> Unit
        }
    }
}
