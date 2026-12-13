package com.webreverse.mcp.mcp.tools

import com.webreverse.mcp.core.common.model.NetworkEntry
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
import kotlinx.serialization.json.putJsonObject

/**
 * 抓包结果 → 接口文档导出。
 *
 * 把当前标签页已采集的请求归纳成：
 * - OpenAPI 3.0（Swagger）：路径按 RESTful 模板化（数字段→{id}），query 参数与请求体 schema 自动推断
 * - Postman Collection v2.1：可直接导入 Postman / Apifox 复现每一个请求
 *
 * 用途：逆向产出的交付物（给后端/前端对齐接口，或作为后续自动化的输入）。
 */
object ApiExportTools {

    private const val MAX_ENTRIES = 500
    private const val MAX_PATHS = 200

    private fun pathTemplate(rawUrl: String): String {
        val noQuery = rawUrl.substringBefore('?')
        val idx = noQuery.indexOf("://")
        if (idx < 0) return noQuery
        val afterHost = noQuery.indexOf('/', idx + 3)
        if (afterHost < 0) return "/"
        return afterHost.let { noQuery.substring(it) }
            .replace(Regex("/\\d+(?=/|$)"), "/{id}")
            .replace(Regex("/[0-9a-fA-F]{16,}(?=/|$)"), "/{hash}")
            .replace(Regex("/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?=/|$)"), "/{uuid}")
    }

    private fun hostOf(rawUrl: String): String {
        val idx = rawUrl.indexOf("://")
        if (idx < 0) return "unknown"
        val rest = rawUrl.substring(idx + 3)
        return rest.substringBefore('/').substringBefore('?')
    }

    private fun queryOf(rawUrl: String): Map<String, String> {
        val q = rawUrl.substringAfter('?', "")
        if (q.isBlank()) return emptyMap()
        return q.split('&').mapNotNull { kv ->
            if (kv.isBlank()) null else {
                val k = kv.substringBefore('=')
                val v = kv.substringAfter('=', "")
                k to v
            }
        }.toMap()
    }

    /** 从 JSON 文本推断一个简化的 JSON Schema */
    private fun inferSchema(text: String?, depth: Int = 0): JsonElement? {
        if (text.isNullOrBlank() || depth > 4) return null
        val t = text.trim()
        if (!t.startsWith("{") && !t.startsWith("[")) return null
        val el = runCatching { Json.parseToJsonElement(t) }.getOrNull() ?: return null
        return schemaOf(el, depth)
    }

    private fun schemaOf(el: JsonElement, depth: Int): JsonElement = when (el) {
        is JsonObject -> buildJsonObject {
            put("type", "object")
            putJsonObject("properties") {
                el.entries.take(60).forEach { (k, v) -> put(k, schemaOf(v, depth + 1)) }
            }
        }
        is JsonArray -> buildJsonObject {
            put("type", "array")
            val first = el.firstOrNull()
            if (first != null) put("items", schemaOf(first, depth + 1))
        }
        is JsonPrimitive -> buildJsonObject {
            put(
                "type",
                when {
                    el.isString -> "string"
                    el.content == "true" || el.content == "false" -> "boolean"
                    el.content.toLongOrNull() != null -> "integer"
                    el.content.toDoubleOrNull() != null -> "number"
                    else -> "string"
                },
            )
        }
    }

    private suspend fun entries(deps: ToolDependencies): List<NetworkEntry> = runCatching {
        val engine = deps.activeSession().engine
        deps.networkInspector.getEntries(engine)
    }.getOrDefault(emptyList())

    fun all(deps: ToolDependencies): List<McpTool> {
        val f = ToolFactory(deps)
        return listOf(
            f.tool(
                "network.export_openapi",
                "把当前标签页已采集的请求导出为 OpenAPI 3.0（Swagger）文档：" +
                    "路径自动模板化（数字段→{id}、长 hex→{hash}、UUID→{uuid}），query 参数与 JSON 请求体 schema 自动推断。" +
                    "适合把逆向结果交给后端对齐接口，或作为后续自动化输入。",
                ToolCategory.NETWORK,
                PermissionScope.READ_NETWORK,
                RiskLevel.LOW,
                inputSchema = Schemas.objectSchema(
                    "urlFilter" to Schemas.strSchema("只导出 URL 含该子串的请求（可选）"),
                    "save" to Schemas.boolSchema("是否落盘到工作目录（默认 true，文件名 openapi.json）"),
                ),
                capabilities = "network,export,openapi",
                cost = 2,
                reliability = 90,
            ) { args ->
                val urlFilter = ToolArgs.str(args, "urlFilter")
                val save = ToolArgs.bool(args, "save", true)
                val all = entries(deps).let { list ->
                    if (urlFilter.isBlank()) list else list.filter { it.url.contains(urlFilter, ignoreCase = true) }
                }
                if (all.isEmpty()) {
                    return@tool McpToolResult.error("NO_ENTRIES", "没有可导出的请求（先访问目标页面、或用 attach_cdp 抓包）")
                }

                val byPath = LinkedHashMap<String, MutableList<NetworkEntry>>()
                all.take(MAX_ENTRIES).forEach { e ->
                    byPath.getOrPut(pathTemplate(e.url)) { mutableListOf() }.add(e)
                }

                val host = all.firstOrNull()?.let { hostOf(it.url) } ?: "unknown"

                val doc = buildJsonObject {
                    put("openapi", "3.0.3")
                    putJsonObject("info") {
                        put("title", "WebReverse MCP 导出 ($host)")
                        put("version", "1.0.0")
                        put("description", "由抓包条目自动生成；共 ${all.size} 条请求，归纳为 ${byPath.size} 个路径")
                    }
                    put("servers", JsonArray(listOf(JsonPrimitive("https://$host"))))
                    putJsonObject("paths") {
                        byPath.entries.take(MAX_PATHS).forEach { (path, list) ->
                            putJsonObject(path) {
                                list.groupBy { it.method.name.lowercase() }.forEach { (method, group) ->
                                    val sample = group.first()
                                    putJsonObject(method) {
                                        put("operationId", "${method}_${path.trim('/').replace(Regex("[^A-Za-z0-9]"), "_")}")
                                        put("summary", "自动导出（样本 ${group.size} 条）")
                                        val q = queryOf(sample.url)
                                        if (q.isNotEmpty()) {
                                            put(
                                                "parameters",
                                                JsonArray(
                                                    q.keys.map { k ->
                                                        buildJsonObject {
                                                            put("name", k)
                                                            put("in", "query")
                                                            put("required", false)
                                                            putJsonObject("schema") { put("type", "string") }
                                                        }
                                                    },
                                                ),
                                            )
                                        }
                                        val bodySchema = inferSchema(sample.requestBody)
                                        if (bodySchema != null) {
                                            putJsonObject("requestBody") {
                                                putJsonObject("content") {
                                                    putJsonObject("application/json") {
                                                        put("schema", bodySchema)
                                                    }
                                                }
                                            }
                                        }
                                        putJsonObject("responses") {
                                            putJsonObject(sample.status.toString()) {
                                                put("description", sample.statusText.ifBlank { "auto" })
                                                val respSchema = inferSchema(sample.responseBody)
                                                if (respSchema != null) {
                                                    putJsonObject("content") {
                                                        putJsonObject("application/json") {
                                                            put("schema", respSchema)
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    put(
                        "x-wrmcp-meta",
                        buildJsonObject {
                            put("entryCount", all.size)
                            put("pathCount", byPath.size)
                            put("truncated", all.size > MAX_ENTRIES)
                        },
                    )
                }

                var savedPath: String? = null
                if (save) {
                    savedPath = runCatching {
                        com.webreverse.mcp.core.common.util.WorkDir.resolve(deps.browserService.appContext(), "openapi.json")
                    }.getOrNull()?.let { file ->
                        runCatching {
                            file.parentFile?.mkdirs()
                            file.writeText(doc.toString())
                            file.absolutePath
                        }.getOrNull()
                    }
                }

                McpToolResult.json(
                    buildJsonObject {
                        put("entries", all.size)
                        put("paths", byPath.size)
                        put("host", host)
                        if (savedPath != null) put("savedTo", savedPath)
                        put("openapi", doc)
                    },
                )
            },
            f.tool(
                "network.export_postman",
                "把当前标签页已采集的请求导出为 Postman Collection v2.1（可直接导入 Postman / Apifox 复现每个请求），" +
                    "含 headers、query、JSON body 与示例响应。",
                ToolCategory.NETWORK,
                PermissionScope.READ_NETWORK,
                RiskLevel.LOW,
                inputSchema = Schemas.objectSchema(
                    "urlFilter" to Schemas.strSchema("只导出 URL 含该子串的请求（可选）"),
                    "save" to Schemas.boolSchema("是否落盘到工作目录（默认 true，文件名 postman_collection.json）"),
                ),
                capabilities = "network,export,postman",
                cost = 2,
                reliability = 90,
            ) { args ->
                val urlFilter = ToolArgs.str(args, "urlFilter")
                val save = ToolArgs.bool(args, "save", true)
                val all = entries(deps).let { list ->
                    if (urlFilter.isBlank()) list else list.filter { it.url.contains(urlFilter, ignoreCase = true) }
                }
                if (all.isEmpty()) {
                    return@tool McpToolResult.error("NO_ENTRIES", "没有可导出的请求")
                }

                val items = all.take(MAX_ENTRIES).map { e ->
                    buildJsonObject {
                        put("name", "${e.method.name} ${pathTemplate(e.url)}")
                        putJsonObject("request") {
                            put("method", e.method.name)
                            putJsonObject("url") {
                                put("raw", e.url)
                                put("protocol", "https")
                                put("host", JsonArray(hostOf(e.url).split('.').map { JsonPrimitive(it) }))
                                put("path", JsonArray(pathTemplate(e.url).trim('/').split('/').map { JsonPrimitive(it) }))
                                val q = queryOf(e.url)
                                if (q.isNotEmpty()) {
                                    put(
                                        "query",
                                        JsonArray(
                                            q.entries.map { (k, v) ->
                                                buildJsonObject { put("key", k); put("value", v) }
                                            },
                                        ),
                                    )
                                }
                            }
                            if (e.requestHeaders.isNotEmpty()) {
                                put(
                                    "header",
                                    JsonArray(
                                        e.requestHeaders.entries.take(40).map { (k, v) ->
                                            buildJsonObject { put("key", k); put("value", v) }
                                        },
                                    ),
                                )
                            }
                            val body = e.requestBody
                            if (!body.isNullOrBlank()) {
                                putJsonObject("body") {
                                    put("mode", "raw")
                                    putJsonObject("options") { putJsonObject("raw") { put("language", "json") } }
                                    put("raw", body.take(50_000))
                                }
                            }
                        }
                        val resp = e.responseBody
                        if (!resp.isNullOrBlank()) {
                            put(
                                "response",
                                JsonArray(
                                    listOf(
                                        buildJsonObject {
                                            put("name", "sample ${e.status}")
                                            put("code", e.status)
                                            put("body", resp.take(20_000))
                                        },
                                    ),
                                ),
                            )
                        }
                    }
                }

                val collection = buildJsonObject {
                    putJsonObject("info") {
                        put("name", "WebReverse MCP Export")
                        putJsonObject("schema") {
                            put("type", "https://schema.getpostman.com/json/collection/v2.1.0/collection.json")
                        }
                    }
                    put("item", JsonArray(items))
                }

                var savedPath: String? = null
                if (save) {
                    savedPath = runCatching {
                        com.webreverse.mcp.core.common.util.WorkDir.resolve(deps.browserService.appContext(), "postman_collection.json")
                    }.getOrNull()?.let { file ->
                        runCatching {
                            file.parentFile?.mkdirs()
                            file.writeText(collection.toString())
                            file.absolutePath
                        }.getOrNull()
                    }
                }

                McpToolResult.json(
                    buildJsonObject {
                        put("entries", all.size)
                        if (savedPath != null) put("savedTo", savedPath)
                        put("collection", collection)
                    },
                )
            },
        )
    }
}
