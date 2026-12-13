package com.webreverse.mcp.mcp.tools

import com.webreverse.mcp.core.common.permission.PermissionScope
import com.webreverse.mcp.core.common.permission.RiskLevel
import com.webreverse.mcp.core.common.util.WorkDir
import com.webreverse.mcp.core.mcp.McpTool
import com.webreverse.mcp.core.mcp.McpToolResult
import com.webreverse.mcp.core.mcp.ToolCategory
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.util.zip.ZipFile

/**
 * APK / ZIP → 内嵌 H5 前端资源提取。
 *
 * 场景：很多 App 的业务页面是 WebView 承载的 H5（assets 里的离线包、
 *   `assets/www`、`assets/h5`、`assets/apps/__UNI__xxx`、`assets/dist` 等），
 * 把里面的 JS/HTML 抽出来喂给 js.* 分析链（反混淆 / 找签名 / sourcemap 还原 /
 * API 发现），比在 App 里动态调试快得多。
 *
 * 只做只读解包，不改动源 APK。
 */
object ApkH5ExtractTools {

    private val WEB_EXT = setOf(
        "js", "mjs", "cjs", "jsx", "ts", "vue", "html", "htm", "css", "json",
        "map", "wxml", "wxss", "wxs", "axml", "acss", "swan", "ux", "wasm",
    )

    private const val MAX_FILE = 24 * 1024 * 1024
    private const val MAX_FILES = 3000

    private fun resolvePath(deps: ToolDependencies, p: String): File {
        val f = File(p)
        return if (f.isAbsolute) f
        else File(WorkDir.directory(deps.browserService.appContext()), p)
    }

    fun all(deps: ToolDependencies): List<McpTool> {
        val f = ToolFactory(deps)
        return listOf(
            f.tool(
                "file.extract_h5_assets",
                "从 APK（或任意 ZIP）中提取内嵌的 H5/前端资源（js/mjs/vue/html/css/json/map/wasm 等），导出到工作目录子文件夹，" +
                    "可直接接 js.deobfuscate / js.extract_strings / re.find_api / js.sourcemap 等分析链。" +
                    "用于「App 内嵌 H5 页面逆向」：先抽静态资源，再离线分析，比动态调试快得多。",
                ToolCategory.FILE,
                PermissionScope.READ_FILE,
                RiskLevel.LOW,
                inputSchema = Schemas.objectSchema(
                    "path" to Schemas.strSchema("APK/ZIP 路径（绝对路径，或相对工作目录）"),
                    "filter" to Schemas.strSchema("只提取条目路径含该子串的文件（如 assets/ / www / dist，默认全部）"),
                    "exclude" to Schemas.strSchema("排除条目路径含该子串（如 node_modules，可选）"),
                    "outDir" to Schemas.strSchema("输出子目录名（默认 <apk名>_h5，位于工作目录下）"),
                    "maxFiles" to Schemas.intSchema("最多提取文件数（默认 3000）"),
                    "minSize" to Schemas.intSchema("忽略小于该字节数的文件（默认 0，可设 64 跳过碎片）"),
                ),
                capabilities = "file,apk,h5,extract",
                cost = 3,
                reliability = 90,
            ) { args ->
                val rawPath = ToolArgs.str(args, "path")
                if (rawPath.isBlank()) {
                    return@tool McpToolResult.error("NO_PATH", "缺少 path（APK/ZIP 路径）")
                }
                val apk = resolvePath(deps, rawPath)
                if (!apk.exists() || !apk.isFile) {
                    return@tool McpToolResult.error("FILE_NOT_FOUND", "文件不存在: ${apk.absolutePath}")
                }

                val filter = ToolArgs.str(args, "filter")
                val exclude = ToolArgs.str(args, "exclude")
                val outName = ToolArgs.str(args, "outDir").ifBlank {
                    apk.name.substringBeforeLast('.') + "_h5"
                }
                val maxFiles = ToolArgs.int(args, "maxFiles", MAX_FILES).coerceIn(1, 20_000)
                val minSize = ToolArgs.int(args, "minSize", 0).coerceAtLeast(0)

                val workRoot = WorkDir.directory(deps.browserService.appContext())
                val outDir = File(workRoot, outName)
                outDir.mkdirs()

                val extracted = ArrayList<Pair<String, Long>>(64)
                var scanned = 0
                var skipped = 0
                var totalBytes = 0L

                try {
                    ZipFile(apk).use { zip ->
                        val entries = zip.entries()
                        while (entries.hasMoreElements() && extracted.size < maxFiles) {
                            val e = entries.nextElement()
                            if (e.isDirectory) continue
                            scanned++
                            val name = e.name
                            if (filter.isNotBlank() && !name.contains(filter, ignoreCase = true)) continue
                            if (exclude.isNotBlank() && name.contains(exclude, ignoreCase = true)) { skipped++; continue }
                            val ext = name.substringAfterLast('.', "").lowercase()
                            if (ext !in WEB_EXT) continue
                            if (e.size > MAX_FILE || (e.size in 0..(minSize - 1))) { skipped++; continue }

                            val flat = name.replace('/', '_').replace('\\', '_')
                            val target = File(outDir, flat)
                            runCatching {
                                zip.getInputStream(e).use { input ->
                                    target.outputStream().use { output -> input.copyTo(output) }
                                }
                                extracted.add(name to target.length())
                                totalBytes += target.length()
                            }.onFailure { skipped++ }
                        }
                    }
                } catch (ex: Exception) {
                    return@tool McpToolResult.error("UNZIP_FAILED", "解包失败: ${ex.message}")
                }

                McpToolResult.json(
                    buildJsonObject {
                        put("apk", apk.absolutePath)
                        put("outDir", outDir.absolutePath)
                        put("scannedEntries", scanned)
                        put("extractedFiles", extracted.size)
                        put("skipped", skipped)
                        put("totalBytes", totalBytes)
                        put(
                            "files",
                            JsonArray(
                                extracted.sortedByDescending { it.second }.take(200).map { (n, s) ->
                                    buildJsonObject {
                                        put("name", n)
                                        put("bytes", s)
                                    }
                                },
                            ),
                        )
                        put(
                            "nextActions",
                            JsonArray(
                                listOf(
                                    "js.extract_strings / js.extract_urls —— 从抽出的 JS 里找接口与常量",
                                    "js.detect_obfuscation → js.deobfuscate_obfuscatorio —— 判断并还原混淆",
                                    "re.find_api / re.find_crypto —— 定位接口与加密点",
                                    "js.sourcemap（sourcemap.recover）—— 有 .map 时整包还原源码树",
                                ).map { JsonPrimitive(it) },
                            ),
                        )
                    },
                )
            },
        )
    }
}
