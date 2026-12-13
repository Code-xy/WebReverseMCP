package com.webreverse.mcp.keepalive

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.webreverse.mcp.WebReverseApp
import com.webreverse.mcp.mcp.McpForegroundService

/**
 * 开机自启：
 *  1. 保活开关开启时拉起保活服务
 *  2. 【P0 新增】若上次 Server 处于"期望运行"态，一并恢复前台服务 + MCP Server
 *     （原实现只起保活服务，手机重启后 Server 不会自恢复，必须手动回 App 启动）
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return

        if (KeepAliveService.isKeepAliveEnabled(context)) {
            KeepAliveService.start(context)
        }

        val shouldRun = runCatching {
            (context.applicationContext as WebReverseApp).container.mcpServerManager.shouldAutoRun()
        }.getOrDefault(false)
        if (shouldRun) {
            McpForegroundService.start(context)
        }
    }
}
