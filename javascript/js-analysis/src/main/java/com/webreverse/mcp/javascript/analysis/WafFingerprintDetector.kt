package com.webreverse.mcp.javascript.analysis

/**
 * WAF / 反爬 / 风控 指纹识别器。
 *
 * 定位：Web 逆向的第一步往往是「对手是谁」——
 * 瑞数的 `ssxmod_itna`、顶象的 `sdenv`、Akamai 的 `_abck`、Cloudflare 的 `__cf_bm`、
 * DataDome 的 `datadome`、Kasada 的 `x-kpsdk-ct`…… 不同厂商的逆向路径差异极大
 * （JS 挑战 / VM 保护 / 纯服务端特征 / 验证码），先识别再选策略能省掉大量试错。
 *
 * 输入：Cookie 串 / 请求响应头 / JS 源码 / HTML / URL / Storage 文本（任意若干项）
 * 输出：按命中权重排序的厂商列表 + 命中证据 + 逆向切入点建议
 *
 * 纯静态、零依赖、可单测；不发任何网络请求。
 */
enum class WafSignalKind(val display: String) {
    COOKIE("cookie"),
    HEADER("header"),
    JS("javascript"),
    HTML("html"),
    URL("url"),
    STORAGE("storage"),
}

data class WafSignal(
    val kind: WafSignalKind,
    val pattern: String,
    val weight: Int = 25,
    val note: String = "",
    val regex: Boolean = false,
)

data class WafVendor(
    val id: String,
    val name: String,
    val region: String,
    val category: String,
    val advice: String,
    val signals: List<WafSignal>,
)

data class WafDetectInput(
    val cookies: String = "",
    val headers: String = "",
    val js: String = "",
    val html: String = "",
    val urls: String = "",
    val storage: String = "",
)

data class WafHit(
    val id: String,
    val name: String,
    val region: String,
    val category: String,
    val score: Int,
    val confidence: Int,
    val evidences: List<String>,
    val advice: String,
)

object WafFingerprintDetector {

    /** JS/HTML 扫描上限，防止超大 bundle 拖慢工具 */
    private const val TEXT_SCAN_LIMIT = 4_000_000
    private const val MAX_EVIDENCE = 6

    private fun c(p: String, w: Int = 25, note: String = "") = WafSignal(WafSignalKind.COOKIE, p, w, note)
    private fun hd(p: String, w: Int = 25, note: String = "") = WafSignal(WafSignalKind.HEADER, p, w, note)
    private fun j(p: String, w: Int = 25, note: String = "") = WafSignal(WafSignalKind.JS, p, w, note)
    private fun hl(p: String, w: Int = 25, note: String = "") = WafSignal(WafSignalKind.HTML, p, w, note)
    private fun u(p: String, w: Int = 25, note: String = "") = WafSignal(WafSignalKind.URL, p, w, note)

    val vendors: List<WafVendor> = listOf(
        // ==================== 国内 ====================
        WafVendor(
            "rushi", "瑞数信息 (Rushi / Botgate)", "CN", "反爬(JS 挑战)",
            "瑞数是国内最重的 JS 挑战之一。切入点：hook document.cookie setter 抓 ssxmod_itna* 写入；" +
                "重点看 \$_ts 初始化与 window.\$_ts 的赋值链；字符串常以 fromCharCode / 大数组形式存放；" +
                "先跑 re.detect_obfuscator + js.detect_obfuscation 判断是否有 VM。",
            listOf(
                c("ssxmod_itna", 45, "瑞数核心 cookie"), c("ssxmod_itna2", 35), c("ssxmod_itna3", 30),
                c("FSSBBIl1UgzbN7N", 50, "瑞数 5 特征 cookie"), c("FSSBB", 30),
                c("ssxmod_itna4", 25),
                j("ssxmod", 35), j("\$_ts", 40, "瑞数全局 ts"), j("\$_tw", 25), j("\$_pr", 20),
                hl("ssxmod_itna", 25),
            ),
        ),
        WafVendor(
            "dingxiang", "顶象 (Dingxiang)", "CN", "风控 SDK(VM)",
            "顶象的 sdenv.js 是自研 VM，需先补环境再跑。切入点：抓 window.sdenv 初始化与 DXID 生成，" +
                "用 reverse.backfill_environment 补浏览器环境；VM 调度器可用 jsvmp.* 一族分析。",
            listOf(
                c("DXID", 45, "顶象设备 ID"), c("dxid", 35), c("dx_", 15),
                j("sdenv", 45, "顶象 VM 运行时"), j("window.sdenv", 40), j("\$_de", 25),
                j("dingxiang", 30), u("dingxiang-inc", 25),
            ),
        ),
        WafVendor(
            "yidun", "网易易盾 (Yidun)", "CN", "验证码/风控",
            "切入点：抓 NECaptchaToken 生成链与 captcha 初始化参数（captchaId/challenge）；" +
                "行为轨迹（鼠标/触摸）通常单独上报，可用 hook 采参数。",
            listOf(
                c("NECaptchaToken", 40), c("YD_", 20), c("yidun", 30),
                j("NECaptcha", 35), j("yidun", 30), u("dun.163.com", 35), u("c.dun.163.com", 30),
            ),
        ),
        WafVendor(
            "aliyun_slw", "阿里云盾 / SLW", "CN", "反爬(JS 挑战)",
            "经典 `var arg1='XXXX'` + acw_sc__v2。切入点：搜 `arg1` 拿到 40 位串，" +
                "算法通常是自定义字符置换（unsbox）+ 异或（hexXor）后写 cookie；脱壳后可直接离线复算。",
            listOf(
                c("acw_sc__v2", 50, "阿里云盾核心 cookie"), c("acw_tc", 30), c("_samesite_flag_", 20),
                c("cdn_sec_tc", 25),
                j("arg1", 30), j("acw_sc__v2", 40), j("unsbox", 25), j("hexXor", 25),
            ),
        ),
        WafVendor(
            "tencent_tdc", "腾讯天御 (TDC)", "CN", "风控 SDK",
            "切入点：抓 tdc_it / TDC_itoken 的生成与上报体；TDC 走独立上报接口，" +
                "用 network.list 过滤 tdc.qq.com / t.captcha.qq.com 定位。",
            listOf(
                c("tdc_it", 40), c("TDC_itoken", 35), c("tdc_sid", 25), c("tdc_", 15),
                j("TDC", 25), u("tdc.qq.com", 35), u("t.captcha.qq.com", 30),
            ),
        ),
        WafVendor(
            "geetest", "极验 (Geetest)", "CN", "验证码",
            "切入点：hook initGeetest 的配置对象（gt/challenge/new_captcha）；" +
                "v4 的 w 参数由 AES+RSA 组合生成，定位顺序：找 `w:` 赋值点 → 看 RSA 公钥常量。",
            listOf(
                c("geetest_", 35), c("gt", 10), c("challenge", 10),
                j("initGeetest", 45, "极验初始化"), j("geetest", 30),
                u("static.geetest.com", 40), u("api.geetest.com", 35), u("geetest.com", 25),
            ),
        ),
        WafVendor(
            "shumei", "数美 (Shumei)", "CN", "风控 SDK",
            "切入点：smidV2 由设备指纹算法生成；风险上报走 fengkongcloud 接口，" +
                "用 network.list 找 sm.js 与上报域名，再 hook 其参数拼装点。",
            listOf(
                c("smidV2", 45, "数美设备 ID"), c("smid", 25), c("smidV2_", 25),
                j("sm.js", 30), j("ishumei", 35), j("fengkongcloud", 35),
                u("fengkongcloud", 30),
            ),
        ),
        WafVendor(
            "aliyun_waf", "阿里云 WAF", "CN", "CDN-WAF",
            "切入点：多为服务端拦 + 少量 JS 校验，先看响应体是否有 WAF 拦截页特征。",
            listOf(
                c("acw_tc", 30), hd("x-waf-", 25), hd("aliyungf_tc", 25),
                hl("waf", 5),
            ),
        ),
        WafVendor(
            "tencent_waf", "腾讯云 WAF", "CN", "CDN-WAF",
            "切入点：关注拦截页与验证跳转；JS 校验较轻，多为纯服务端判定。",
            listOf(
                c("wafsid", 30), c("TencentWAF", 35), j("TencentWAF", 30),
                hd("x-waf-", 15),
            ),
        ),
        WafVendor(
            "yunjiasu", "百度云加速", "CN", "CDN-WAF",
            "切入点：以 CDN 层规则为主，注意请求特征（UA/频率/参数形态）而非 JS。",
            listOf(
                hd("yunjiasu", 35), hd("yunjiasu-ngn", 30), c("yjs_", 20),
            ),
        ),
        WafVendor(
            "chaitin", "长亭雷池 (SafeLine)", "CN", "CDN-WAF",
            "切入点：语义分析型 WAF，重点看拦截原因（参数语义），纯特征绕过效果差。",
            listOf(hd("safeLine", 30), hl("SafeLine", 25), hl("雷池", 25)),
        ),
        WafVendor(
            "dbappsecurity", "安恒 (DBAPPSecurity)", "CN", "CDN-WAF",
            "切入点：看拦截页特征与 cookie 标记，优先判断是云 WAF 还是本地设备。",
            listOf(c("dbappsecurity", 30), hl("安恒", 20), hd("x-waf-", 10)),
        ),

        // ==================== 国外 ====================
        WafVendor(
            "akamai", "Akamai Bot Manager", "INTL", "反爬(传感器数据)",
            "切入点：_abck 由 sensor_data 经后台校验后改写，sensor_data 由 bmak/akam 生成的" +
                "长串（含鼠标/触摸/时间等）。先 hook 汇总点抓 sensor_data 原文，" +
                "再看是否只需重放；注意 _abck 有『有效/无效』双态（-1 结尾）。",
            listOf(
                c("_abck", 50, "Akamai 核心 cookie"), c("bm_sz", 35), c("ak_bmsc", 35),
                c("bm_sv", 30), c("bm_mi", 25), c("AKA_A2", 20),
                j("sensor_data", 45, "传感器数据"), j("bmak", 30), j("akam/", 25),
                hd("x-akamai-", 20),
            ),
        ),
        WafVendor(
            "cloudflare", "Cloudflare (Bot Mgmt / Turnstile)", "INTL", "反爬(JS 挑战)",
            "切入点：区分托管挑战(jsd/main.js)与 Turnstile。cf_clearance 由挑战页签发，" +
                "JS 侧关键在 `challenge-platform` 的加密 blob；若走 Turnstile 则看 sitekey 与回调。",
            listOf(
                c("__cf_bm", 45), c("cf_clearance", 45), c("__cfduid", 25), c("cf_chl_", 35),
                c("_cfuvid", 20),
                j("challenge-platform", 40), j("/cdn-cgi/challenge-platform/", 40),
                j("turnstile", 30), j("jsd/main.js", 25),
                hd("cf-ray", 30, "Cloudflare 必有"), hd("cf-cache-status", 25),
                u("challenges.cloudflare.com", 35),
            ),
        ),
        WafVendor(
            "datadome", "DataDome", "INTL", "反爬(JS 挑战)",
            "切入点：datadome cookie 由 tag.js/dd.js 计算；关键是定位加密入口（常见于 `ddjskey`），" +
                "可用 js.extract_strings 搜 `dd` 前缀常量；注意其有 iframe 二次校验。",
            listOf(
                c("datadome", 45), c("dd_", 10),
                j("datadome", 35), j("dd.js", 25), u("js.datadome.co", 35), u("api-js.datadome.co", 35),
                hd("x-datadome", 30),
            ),
        ),
        WafVendor(
            "kasada", "Kasada", "INTL", "反爬(VM)",
            "切入点：x-kpsdk-* 头由高度混淆的 VM（ips.js / p.js）生成，逆向成本高。" +
                "建议先用 jsvmp.* 判断 VM 结构，再考虑整体重放而非还原算法。",
            listOf(
                hd("x-kpsdk-ct", 50), hd("x-kpsdk-cd", 45), hd("x-kpsdk-v", 30),
                c("kpsdk", 25),
                j("kpsdk", 30), j("KPSDK", 25), j("ips.js", 25), j("p.js", 10),
            ),
        ),
        WafVendor(
            "perimeterx", "PerimeterX / HUMAN", "INTL", "反爬(JS 挑战)",
            "切入点：px 脚本混淆较重，先抓 _px 系列 cookie 生成与 pxhd 指纹；" +
                "其上报体里含大量环境指纹，可用 hook 采参数后判断哪些是必要项。",
            listOf(
                c("_px", 45), c("_pxhd", 40), c("_pxvid", 35), c("_px3", 30), c("pxvid", 20),
                j("perimeterx", 35), j("_pxAppId", 35), j("px.js", 25),
                hd("x-px-", 25),
            ),
        ),
        WafVendor(
            "imperva", "Imperva / Incapsula", "INTL", "反爬(JS 挑战)",
            "切入点：reese84 是较新的令牌（由脚本计算），老站点用 incap_ses_。" +
                "先确认是纯 cookie 校验还是要求重放整个 _Incapsula_Resource 请求。",
            listOf(
                c("incap_ses_", 45), c("visid_incap_", 35), c("nlbi_", 25), c("reese84", 45),
                j("_Incapsula_Resource", 40), j("reese84", 30),
            ),
        ),
        WafVendor(
            "f5_asm", "F5 BIG-IP ASM", "INTL", "WAF",
            "切入点：TSxxxx cookie 由一段 JS 挑战计算，常见于 TSPD_ 挑战页；" +
                "解密/重算脚本较短，适合逐行还原。",
            listOf(
                c("TSPD_", 40), c("BIGipServer", 35), c("TS01", 30), c("F5_", 20),
                j("TSPD", 35),
            ),
        ),
        WafVendor(
            "aws_waf", "AWS WAF", "INTL", "WAF(挑战)",
            "切入点：aws-waf-token 由 challenge.js 的 PoW/指纹生成；" +
                "若只需 token，可抓一次有效值判断有效期与绑定条件。",
            listOf(
                c("aws-waf-token", 50), j("awswaf", 35), j("challenge.js", 25),
                hd("x-amzn-waf-", 30),
            ),
        ),
        WafVendor(
            "recaptcha", "Google reCAPTCHA", "INTL", "验证码",
            "切入点：注意 reCAPTCHA v3 是无感评分（看 sitekey + 行为埋点），" +
                "通常不阻断接口，优先判断它是否真的参与鉴权。",
            listOf(
                j("google.com/recaptcha", 45), j("g-recaptcha", 40), j("grecaptcha", 35),
                hl("g-recaptcha", 30),
            ),
        ),
        WafVendor(
            "hcaptcha", "hCaptcha", "INTL", "验证码",
            "切入点：与 reCAPTCHA 类似，重点看 sitekey 与 siteverify 是否服务端强校验。",
            listOf(
                j("hcaptcha.com", 45), j("h-captcha", 35), j("hcaptcha", 30),
                u("hcaptcha.com", 30),
            ),
        ),
        WafVendor(
            "turnstile", "Cloudflare Turnstile", "INTL", "验证码",
            "切入点：无感验证，token 一次性；若接口强校验则必须走真实浏览器流程。",
            listOf(
                j("challenges.cloudflare.com/turnstile", 45), j("cf-turnstile", 40),
                u("challenges.cloudflare.com", 25),
            ),
        ),
        WafVendor(
            "sucuri", "Sucuri CloudProxy", "INTL", "CDN-WAF",
            "切入点：CDN 层规则为主，注意 cookie 与拦截页特征。",
            listOf(c("sucuri_cloudproxy_", 40), c("sucuri", 20), hl("Sucuri", 25)),
        ),
        WafVendor(
            "radware", "Radware Bot Manager", "INTL", "反爬",
            "切入点：JS 挑战 + 指纹；先定位上报接口再看参数构成。",
            listOf(j("Radware", 35), j("perfdrive", 30), c("Radware", 20)),
        ),
        WafVendor(
            "fastly", "Fastly / Signal Sciences", "INTL", "CDN-WAF",
            "切入点：以边缘规则为主，注意响应头的 WAF 标记。",
            listOf(hd("x-served-by", 15), hd("x-fastly-", 25), c("_fs_", 15),
                hd("x-sigsci-", 30)),
        ),
        WafVendor(
            "barracuda", "Barracuda WAF", "INTL", "WAF",
            "切入点：会话 cookie + 少量 JS 校验。",
            listOf(c("barra_counter_session", 40), c("BNI_", 20)),
        ),
    )

    private val regexCache = HashMap<String, Regex>()

    private fun match(haystack: String, s: WafSignal): Boolean {
        if (haystack.isEmpty()) return false
        return if (s.regex) {
            val re = regexCache.getOrPut(s.pattern) { Regex(s.pattern, RegexOption.IGNORE_CASE) }
            re.containsMatchIn(haystack)
        } else {
            haystack.contains(s.pattern, ignoreCase = true)
        }
    }

    /** 执行识别；返回按 score 降序的命中列表（最多 [topN] 条） */
    fun detect(input: WafDetectInput, topN: Int = 10): List<WafHit> {
        val pool = mapOf(
            WafSignalKind.COOKIE to input.cookies,
            WafSignalKind.HEADER to input.headers,
            WafSignalKind.JS to input.js.take(TEXT_SCAN_LIMIT),
            WafSignalKind.HTML to input.html.take(TEXT_SCAN_LIMIT),
            WafSignalKind.URL to input.urls,
            WafSignalKind.STORAGE to input.storage,
        )

        val hits = ArrayList<WafHit>(vendors.size)
        for (v in vendors) {
            var score = 0
            val evidences = ArrayList<String>(4)
            for (s in v.signals) {
                val hay = pool[s.kind] ?: continue
                if (match(hay, s)) {
                    score += s.weight
                    if (evidences.size < MAX_EVIDENCE) {
                        evidences.add(
                            buildString {
                                append(s.kind.display).append(": ").append(s.pattern)
                                if (s.note.isNotEmpty()) append(" (").append(s.note).append(')')
                                append(" +").append(s.weight)
                            },
                        )
                    }
                }
            }
            if (score > 0) {
                hits.add(
                    WafHit(
                        id = v.id,
                        name = v.name,
                        region = v.region,
                        category = v.category,
                        score = score,
                        confidence = score.coerceAtMost(99),
                        evidences = evidences,
                        advice = v.advice,
                    ),
                )
            }
        }
        return hits.sortedByDescending { it.score }.take(topN)
    }

    /** 供 UI/tools 展示的厂商总数 */
    fun vendorCount(): Int = vendors.size
}
