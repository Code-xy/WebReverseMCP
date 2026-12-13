package com.webreverse.mcp.mcp.tools

import com.webreverse.mcp.core.common.permission.PermissionScope
import com.webreverse.mcp.core.common.permission.RiskLevel
import com.webreverse.mcp.core.mcp.McpTool
import com.webreverse.mcp.core.mcp.McpToolResult
import com.webreverse.mcp.core.mcp.ToolCategory
import com.webreverse.mcp.javascript.analysis.WafDetectInput
import com.webreverse.mcp.javascript.analysis.WafFingerprintDetector
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/**
 * 风控/反爬指纹识别工具（`re.detect_waf` / `re.waf_vendors`）。
 *
 * 动机：Web 逆向第一步是「对手是谁」。瑞数 / 顶象 / 易盾 / 阿里云盾 / Akamai /
 * Cloudflare / DataDome / Kasada / PerimeterX … 逆向路径差异极大，先识别再选策略。
 *
 * 数据来源：
 * - 显式传入（cookies / headers / js / html / urls / storage）
 * - 未传时自动采集当前标签页（cookie / 页面源 / 脚本 / localStorage）
 */
object WafFingerprintTools {

    /** 采集页面脚本的 JS 片段（不依赖任何框架，纯 DOM 遍历） */
    private const val COLLECT_SCRIPTS_JS = """
(function(){
  try {
    var out = [];
    var ss = document.scripts || [];
    for (var i = 0; i < ss.length; i++) {
      var s = ss[i];
      if (s.src) { out.push(s.src); }
      else if (s.textContent && s.textContent.length < 200000) { out.push(s.textContent); }
    }
    return out.join('\n');
  } catch (e) { return ''; }
})()
"""

    fun all(deps: ToolDependencies): List<McpTool> {
        val f = ToolFactory(deps)
        return listOf(
            f.tool(
                "re.detect_waf",
                "WAF/反爬/风控指纹识别：从 Cookie / 响应头 / JS / HTML / URL / Storage 中识别目标站点使用的防护厂商" +
                    "（瑞数、顶象、易盾、阿里云盾、极验、Akamai、Cloudflare、DataDome、Kasada、PerimeterX、Imperva、" +
                    "F5、AWS WAF、reCAPTCHA/Turnstile…，共 25 家），输出命中证据、置信度与逆向切入点建议。" +
                    "不传任何参数时自动采集当前标签页（cookie / 页面源 / 脚本 / localStorage）。" +
                    "建议作为 web 逆向流程的第一步调用。",
                ToolCategory.REVERSE,
                PermissionScope.READ_PAGE,
                RiskLevel.LOW,
                inputSchema = buildJsonObject {
                    put("type", "object")
                    putJsonObject("properties") {
                        putJsonObject("cookies") {
                            put("type", "string")
                            put("description", "Cookie 串（如 a=1; b=2）或 cookie 名列表；留空自动采集当前标签页")
                        }
                        putJsonObject("headers") {
                            put("type", "string")
                            put("description", "请求/响应头文本（含 set-cookie 最好）；留空跳过")
                        }
                        putJsonObject("js") {
                            put("type", "string")
                            put("description", "JS 源码文本（页面脚本或反混淆后的 bundle）；留空自动采集")
                        }
                        putJsonObject("html") {
                            put("type", "string")
                            put("description", "HTML 源码；留空自动采集")
                        }
                        putJsonObject("urls") {
                            put("type", "string")
                            put("description", "URL 列表（空格或换行分隔），用于按域名/路径特征识别；留空自动用当前 URL")
                        }
                        putJsonObject("storage") {
                            put("type", "string")
                            put("description", "localStorage/sessionStorage 的键值转储文本；留空自动采集")
                        }
                        putJsonObject("autoCollect") {
                            put("type", "boolean")
                            put("description", "是否自动采集当前标签页（默认 true）")
                        }
                        putJsonObject("topN") {
                            put("type", "integer")
                            put("description", "最多返回几家命中的厂商（默认 10）")
                        }
                    }
                },
                capabilities = "static-analysis,waf-fingerprint",
                cost = 1,
                reliability = 95,
            ) { args ->
                val autoCollect = ToolArgs.bool(args, "autoCollect", true)

                var cookies = ToolArgs.str(args, "cookies")
                var headers = ToolArgs.str(args, "headers")
                var js = ToolArgs.str(args, "js")
                var html = ToolArgs.str(args, "html")
                var urls = ToolArgs.str(args, "urls")
                var storage = ToolArgs.str(args, "storage")

                var collected = false
                if (autoCollect) {
                    val engine = runCatching { deps.activeSession().engine }.getOrNull()
                    if (engine != null) {
                        collected = true
                        if (cookies.isBlank()) {
                            cookies = runCatching {
                                engine.getCookies().joinToString("; ") { ck ->
                                    "${ck["name"] ?: ""}=${ck["value"] ?: ""}"
                                }
                            }.getOrDefault("")
                        }
                        if (html.isBlank()) {
                            html = runCatching { engine.getPageSource() }.getOrNull().orEmpty()
                        }
                        if (urls.isBlank()) {
                            urls = runCatching { engine.currentUrl() }.getOrNull().orEmpty()
                        }
                        if (js.isBlank()) {
                            js = runCatching { engine.evaluateJavascript(COLLECT_SCRIPTS_JS) }
                                .getOrNull().orEmpty()
                        }
                        if (storage.isBlank()) {
                            storage = runCatching {
                                val local = engine.getLocalStorage()
                                val session = engine.getSessionStorage()
                                (local.entries + session.entries).joinToString("; ") { (k, v) ->
                                    "$k=${v.take(64)}"
                                }
                            }.getOrDefault("")
                        }
                    }
                }

                if (cookies.isBlank() && headers.isBlank() && js.isBlank() &&
                    html.isBlank() && urls.isBlank() && storage.isBlank()
                ) {
                    return@tool McpToolResult.error(
                        "NO_INPUT",
                        "没有可分析的输入：既未传参数，也未能自动采集当前标签页（是否已打开页面？）",
                    )
                }

                val topN = ToolArgs.optInt(args, "topN") ?: 10
                val input = WafDetectInput(
                    cookies = cookies,
                    headers = headers,
                    js = js,
                    html = html,
                    urls = urls,
                    storage = storage,
                )
                val hits = WafFingerprintDetector.detect(input, topN)

                val json = buildJsonObject {
                    put("matched", hits.size)
                    put("vendorsInDb", WafFingerprintDetector.vendorCount())
                    put("autoCollected", collected)
                    put(
                        "inputStats",
                        buildJsonObject {
                            put("cookies", cookies.length)
                            put("headers", headers.length)
                            put("js", js.length)
                            put("html", html.length)
                            put("urls", urls.length)
                            put("storage", storage.length)
                        },
                    )
                    put(
                        "hits",
                        JsonArray(
                            hits.map { h ->
                                buildJsonObject {
                                    put("id", h.id)
                                    put("name", h.name)
                                    put("region", h.region)
                                    put("category", h.category)
                                    put("score", h.score)
                                    put("confidence", h.confidence)
                                    put(
                                        "evidences",
                                        JsonArray(h.evidences.map { kotlinx.serialization.json.JsonPrimitive(it) }),
                                    )
                                    put("advice", h.advice)
                                }
                            },
                        ),
                    )
                    put(
                        "summary",
                        if (hits.isEmpty()) {
                            "未识别出已知防护厂商（可能站点无 WAF/反爬，或特征已被裁剪）"
                        } else {
                            hits.joinToString(" | ") { "${it.name}(置信 ${it.confidence})" }
                        },
                    )
                }
                McpToolResult.json(json)
            },
            f.tool(
                "re.waf_vendors",
                "列出内置的风控/反爬/验证码指纹库支持的全部厂商（供 AI 了解可识别范围）",
                ToolCategory.REVERSE,
                PermissionScope.READ_PAGE,
                RiskLevel.LOW,
                capabilities = "static-analysis,waf-fingerprint",
                cost = 1,
                reliability = 100,
            ) { _ ->
                val json = buildJsonObject {
                    put("count", WafFingerprintDetector.vendorCount())
                    put(
                        "vendors",
                        JsonArray(
                            WafFingerprintDetector.vendors.map { v ->
                                buildJsonObject {
                                    put("id", v.id)
                                    put("name", v.name)
                                    put("region", v.region)
                                    put("category", v.category)
                                    put("signals", v.signals.size)
                                }
                            },
                        ),
                    )
                }
                McpToolResult.json(json)
            },
        )
    }
}
