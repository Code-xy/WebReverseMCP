package com.webreverse.mcp.mcp.tools

import com.webreverse.mcp.core.common.permission.PermissionScope
import com.webreverse.mcp.core.common.permission.RiskLevel
import com.webreverse.mcp.core.mcp.McpTool
import com.webreverse.mcp.core.mcp.McpToolResult
import com.webreverse.mcp.core.mcp.ToolCategory
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * obfuscator.io / javascript-obfuscator 专用反混淆。
 *
 * 为什么需要专用还原器：这类工具的核心手法是
 *   1) 把所有字符串塞进一个数组 `_0x1a2b = ['\x61\x62', ...]`
 *   2) 用 IIFE 对数组做**整体轮转**（位移量藏在调用尾部 `}(arr, 0x123))`）
 *   3) 访问器函数 `_0x2a3b(i)` 内部做 `i = i - 0xBASE` 后再取数组
 *   4) 字符串用 `\xNN` / `\uNNNN` 转义
 * 因此通用 deobfuscate（基于 AST/常量折叠）往往看不出明文 —— 必须把
 * 数组 + 轮转 + 偏移三者一起还原。
 *
 * 本工具不执行任何 JS：纯文本/正则 + 数组解析 + 两种轮转方向启发式择一
 * （取还原后可打印字符占比更高者，避免方向判断错误）。
 */
object ObfuscatorIoDeobfTools {

    private const val MAX_SOURCE = 6_000_000
    private const val MAX_ARR = 20_000

    /** 从 `[ ... ]` 里解析字符串/数字元素（正确处理引号与转义） */
    private fun parseArray(body: String): List<String> {
        val out = ArrayList<String>(64)
        var i = 0
        val n = body.length
        while (i < n && out.size < MAX_ARR) {
            val c = body[i]
            when {
                c == '\'' || c == '"' -> {
                    val quote = c
                    val sb = StringBuilder()
                    i++
                    while (i < n) {
                        val ch = body[i]
                        if (ch == '\\' && i + 1 < n) {
                            val nx = body[i + 1]
                            sb.append(
                                when (nx) {
                                    'n' -> '\n'
                                    'r' -> '\r'
                                    't' -> '\t'
                                    '\\' -> '\\'
                                    '\'' -> '\''
                                    '"' -> '"'
                                    'x' -> {
                                        if (i + 3 < n) {
                                            val hex = body.substring(i + 2, i + 4)
                                            val v = hex.toIntOrNull(16)
                                            if (v != null) { i += 2; v.toChar() } else nx
                                        } else nx
                                    }
                                    'u' -> {
                                        if (i + 5 < n) {
                                            val hex = body.substring(i + 2, i + 6)
                                            val v = hex.toIntOrNull(16)
                                            if (v != null) { i += 4; v.toChar() } else nx
                                        } else nx
                                    }
                                    else -> nx
                                },
                            )
                            i += 2
                        } else if (ch == quote) {
                            i++
                            break
                        } else {
                            sb.append(ch)
                            i++
                        }
                    }
                    out.add(sb.toString())
                }
                c.isLetterOrDigit() || c == '-' || c == '+' || c == '.' -> {
                    val start = i
                    while (i < n && (body[i].isLetterOrDigit() || body[i] in "-+._")) i++
                    out.add(body.substring(start, i))
                }
                else -> i++
            }
        }
        return out
    }

    /** 找到最外层数组定义体 */
    private fun extractArrayBody(src: String): String? {
        val m = Regex("""[A-Za-z_][\w]*\s*=\s*\[""").find(src) ?: return null
        val open = src.indexOf('[', m.range.first)
        if (open < 0) return null
        var depth = 0
        var i = open
        var inStr = false
        var quote = ' '
        while (i < src.length) {
            val c = src[i]
            if (inStr) {
                if (c == '\\') i++
                else if (c == quote) inStr = false
            } else {
                when (c) {
                    '\'', '"' -> { inStr = true; quote = c }
                    '[' -> depth++
                    ']' -> {
                        depth--
                        if (depth == 0) return src.substring(open + 1, i)
                    }
                }
            }
            i++
        }
        return null
    }

    private fun printableRatio(s: String): Double {
        if (s.isEmpty()) return 0.0
        val ok = s.count { it.code in 0x20..0x7E || it.code in 0x4E00..0x9FFF }
        return ok.toDouble() / s.length
    }

    private fun unescape(s: String): String = s
        .replace(Regex("""\\x([0-9a-fA-F]{2})""")) { m ->
            m.groupValues[1].toIntOrNull(16)?.toChar()?.toString() ?: m.value
        }
        .replace(Regex("""\\u([0-9a-fA-F]{4})""")) { m ->
            m.groupValues[1].toIntOrNull(16)?.toChar()?.toString() ?: m.value
        }

    fun all(deps: ToolDependencies): List<McpTool> {
        val f = ToolFactory(deps)
        return listOf(
            f.tool(
                "js.deobfuscate_obfuscatorio",
                "obfuscator.io / javascript-obfuscator 专用反混淆：抽取 _0x 字符串数组、还原数组轮转位移、还原访问器偏移，" +
                    "把 _0x2a3b(0x1a3) 这类调用替换回明文字符串，并还原 \\xNN / \\uNNNN 转义。" +
                    "通用 js.deobfuscate 对这类输出往往无效（字符串被拆成数组 + 索引调用），需要本专用还原器。",
                ToolCategory.JAVASCRIPT,
                PermissionScope.READ_PAGE,
                RiskLevel.LOW,
                inputSchema = Schemas.objectSchema(
                    "source" to Schemas.strSchema("混淆后的 JS 源码（与 scriptId 二选一）"),
                    "scriptId" to Schemas.strSchema("页面脚本 id（来自 debugger_script.list_scripts）"),
                    "maxReplacements" to Schemas.intSchema("最多替换次数（默认 5000，防止超大文件卡顿）"),
                    "unescape" to Schemas.boolSchema("是否同时还原 \\xNN / \\uNNNN 转义（默认 true）"),
                ),
                capabilities = "deobfuscate,obfuscator-io,string-array",
                cost = 4,
                reliability = 75,
            ) { args ->
                var src = ToolArgs.str(args, "source")
                if (src.isBlank()) {
                    val sid = ToolArgs.str(args, "scriptId")
                    if (sid.isBlank()) {
                        return@tool McpToolResult.error("NO_SOURCE", "需要 source 或 scriptId")
                    }
                    // 通过页面求值拿脚本源码（与 debugger 工具同源思路）
                    val engine = runCatching { deps.activeSession().engine }.getOrNull()
                        ?: return@tool McpToolResult.error("NO_PAGE", "无法访问当前页面")
                    val script = "var s=document.getElementById('$sid');s?s.textContent:''"
                    src = runCatching { engine.evaluateJavascript(script) }.getOrNull().orEmpty()
                    if (src.isBlank()) {
                        return@tool McpToolResult.error("SCRIPT_NOT_FOUND", "未取到脚本源码（可先用 debugger_script.get_script_source 拿到再传 source）")
                    }
                }
                if (src.length > MAX_SOURCE) src = src.take(MAX_SOURCE)

                val arrBody = extractArrayBody(src)
                if (arrBody == null) {
                    return@tool McpToolResult.error(
                        "NO_STRING_ARRAY",
                        "未找到 _0x 字符串数组定义（该文件可能不是 obfuscator.io 输出）",
                    )
                }
                var arr = parseArray(arrBody)
                if (arr.isEmpty()) {
                    return@tool McpToolResult.error("EMPTY_ARRAY", "字符串数组为空或解析失败")
                }

                // base：访问器里的 `i = i - 0xBASE`
                val base = Regex("""-\s*0x([0-9a-fA-F]+)\s*;""").find(src)
                    ?.groupValues?.get(1)?.toIntOrNull(16) ?: 0

                // shift：数组轮转 IIFE 尾部的 `}(arr, 0xNNN))`
                val shift = Regex("""\}\)\s*\(\s*[A-Za-z_][\w]*\s*,\s*0x([0-9a-fA-F]+)\s*\)""")
                    .find(src)?.groupValues?.get(1)?.toIntOrNull(16) ?: 0

                val len = arr.size
                // 两种轮转方向都试，选取还原后"可打印字符占比"更高的那个
                val candA = ArrayList<String>(len)
                val candB = ArrayList<String>(len)
                for (k in 0 until len) {
                    val idxA = ((k + shift) % len + len) % len
                    val idxB = ((k - shift) % len + len) % len
                    candA.add(arr[idxA])
                    candB.add(arr[idxB])
                }
                val sampleIdx = (0 until len).filter { it % 7 == 0 }.take(200)
                val ra = sampleIdx.map { candA.getOrElse(it) { "" } }.joinToString("")
                val rb = sampleIdx.map { candB.getOrElse(it) { "" } }.joinToString("")
                val useA = printableRatio(ra) >= printableRatio(rb)
                arr = if (useA) candA else candB

                // 替换 `_0xXXXX(0xNNN)` → arr[(NNN - base) mod len]
                val maxRep = ToolArgs.int(args, "maxReplacements", 5000).coerceIn(1, 50_000)
                var replaced = 0
                val re = Regex("""[A-Za-z_][\w]*\s*\(\s*0x([0-9a-fA-F]+)\s*\)""")
                val out = re.replace(src) { m ->
                    if (replaced >= maxRep) return@replace m.value
                    val raw = m.groupValues[1].toIntOrNull(16) ?: return@replace m.value
                    val idx = ((raw - base) % len + len) % len
                    val v = arr.getOrNull(idx) ?: return@replace m.value
                    replaced++
                    "'" + v.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"
                }

                val finalText = if (ToolArgs.bool(args, "unescape", true)) unescape(out) else out

                McpToolResult.json(
                    buildJsonObject {
                        put("arraySize", len)
                        put("base", base)
                        put("shift", shift)
                        put("rotationDirection", if (useA) "+" else "-")
                        put("replacements", replaced)
                        put("truncated", replaced >= maxRep)
                        put("sourceLength", src.length)
                        put("resultLength", finalText.length)
                        put(
                            "sample",
                            JsonArray(arr.take(25).map { JsonPrimitive(it.take(80)) }),
                        )
                        put("deobfuscated", finalText)
                    },
                )
            },
        )
    }
}
