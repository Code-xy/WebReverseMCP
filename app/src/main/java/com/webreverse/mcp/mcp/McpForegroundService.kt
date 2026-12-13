package com.webreverse.mcp.mcp

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.webreverse.mcp.MainActivity
import com.webreverse.mcp.R
import com.webreverse.mcp.WebReverseApp
import com.webreverse.mcp.core.logging.LogCategory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * MCP Server 前台服务：保持 MCP Server 在后台持续运行。
 *
 * 【本文件为修复版，改动点见行内 P0-x 注释】
 *
 * 生命周期职责（必须与 McpServerManager 的启停保持一致）：
 *   - start()        → 启动本前台服务 → onStartCommand 里拉起 MCP Server
 *   - stop()         → stopService → onDestroy 兜底关闭 MCP Server
 *   - requestStop()  → 后台（如通知栏按钮）走 ACTION_STOP，先关 Server 再 stopSelf
 *
 * ---------------------------------------------------------------------------
 * 原实现的三处缺陷（也就是"开着开着中断"的结构性来源）：
 *   P0-1 全工程没有任何地方调用本服务 → Server 实际由 UI 按钮直接启动，
 *        没有前台服务托管，进程被系统回收后 Server 即中断且无自愈。
 *   P0-2 ACTION_STOP 分支先 stopSelf() 再停 Server：stopSelf 触发的 onDestroy
 *        会 cancel serviceScope，把尚未完成的停止协程一并取消 → Server 关不干净。
 *   P0-3 静态 stop() 用 startService()：Android 8+ 后台调用会抛
 *        IllegalStateException；且 start() 本身没有 try/catch，后台场景直接崩。
 * ---------------------------------------------------------------------------
 */
class McpForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var started = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            // P0-2：先关 Server，再 stopSelf —— 顺序不能反
            ACTION_STOP -> {
                serviceScope.launch {
                    // NonCancellable：即使随后 stopSelf 触发 onDestroy 取消了 scope，
                    // 这段收尾也必须跑完
                    runCatching {
                        withContext(NonCancellable) { shutdownServer("前台服务已停止 MCP Server") }
                    }
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            else -> {
                // 立即进入前台，满足 startForegroundService 的 5s 约束
                startForeground(NOTIFICATION_ID, buildNotification("MCP Server 启动中..."))

                if (!started) {
                    started = true
                    val container = (application as WebReverseApp).container
                    serviceScope.launch {
                        // 尊重"期望运行"意图：用户已显式停止时，服务被系统重启也不再把
                        // Server 拉起来（原实现不检查，会导致停止后又被拉活）
                        val ok = if (container.mcpServerManager.shouldAutoRun()) {
                            runCatching { container.mcpServerManager.start() }.getOrDefault(false)
                        } else {
                            false
                        }
                        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                        if (ok) {
                            nm.notify(
                                NOTIFICATION_ID,
                                buildNotification("MCP Server 运行中: ${container.mcpServerManager.serverAddress()}"),
                            )
                            container.logger.i(LogCategory.MCP, "前台服务已启动 MCP Server")
                        } else {
                            nm.notify(NOTIFICATION_ID, buildNotification("MCP Server 启动失败"))
                        }
                    }
                }
            }
        }
        return START_STICKY
    }

    /**
     * 收尾关闭：停 Server + 清除"期望运行"标记。
     * 只关闭 Server 时不做 stopSelf（由调用方决定），方便 ACTION_STOP / onDestroy 复用。
     */
    private suspend fun shutdownServer(log: String) {
        val container = (application as WebReverseApp).container
        runCatching { container.mcpServerManager.stop() }
        container.logger.i(LogCategory.MCP, log)
    }

    override fun onDestroy() {
        // 兜底：只有当用户已明确关闭（期望运行=false）时才同步关停 Server。
        // 若是"系统回收服务"的普通场景（期望运行仍为 true），保留 Server 交给
        // Watchdog 维持，避免服务重启与 Server 反复起停抖动。
        val container = runCatching { (application as WebReverseApp).container }.getOrNull()
        if (container != null && !container.mcpServerManager.shouldAutoRun()) {
            runCatching {
                // withTimeoutOrNull 防止 Netty 优雅关闭 + 端口等待把主线程阻塞到 ANR
                runBlocking {
                    withTimeoutOrNull(3_000L) {
                        runCatching { withContext(NonCancellable) { shutdownServer("前台服务 onDestroy 已停止 MCP Server") } }
                    }
                }
            }
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun buildNotification(content: String): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, McpForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.mcp_server_running))
            .setContentText(content)
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "停止", stopPendingIntent)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "MCP Server",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "保持 MCP Server 在后台运行"
                setShowBadge(false)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    companion object {
        private const val CHANNEL_ID = "mcp_server_channel"
        private const val NOTIFICATION_ID = 1001
        const val ACTION_STOP = "com.webreverse.mcp.action.STOP_MCP"

        /** 拉起前台服务（会同时按"期望运行"意图决定是否启动 MCP Server） */
        fun start(context: Context) {
            val appCtx = context.applicationContext
            // P1：确保 WorkManager 复活任务在册 —— 进程被强杀/系统回收后，
            // 由系统调度拉起进程执行该任务，从而恢复 Server
            runCatching { com.webreverse.mcp.keepalive.ServerReviveWorker.schedule(appCtx) }
            // P0-3：补 try/catch —— Android 12+ 后台启动前台服务受限时抛
            // ForegroundServiceStartNotAllowedException，不能让它直接崩进程
            try {
                val intent = Intent(appCtx, McpForegroundService::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    appCtx.startForegroundService(intent)
                } else {
                    appCtx.startService(intent)
                }
            } catch (e: Exception) {
                android.util.Log.w("McpForegroundService", "start 失败（可能受后台启动限制）: ${e.message}")
            }
        }

        /**
         * P0-3：原实现用 startService(ACTION_STOP)，Android 8+ 在后台会抛
         * IllegalStateException。这里改为 stopService —— 由 onDestroy 兜底关 Server
         * （与"期望运行"标记联动，见 onDestroy）。
         * 注意：调用方应确保 mcpServerManager.stop() 已/将被调用以清除期望运行标记。
         */
        fun stop(context: Context) {
            val appCtx = context.applicationContext
            try {
                appCtx.stopService(Intent(appCtx, McpForegroundService::class.java))
            } catch (e: Exception) {
                android.util.Log.w("McpForegroundService", "stop 失败: ${e.message}")
            }
        }

        /**
         * 后台请求停止：走 ACTION_STOP 让前台服务内部"先关 Server 再 stopSelf"，
         * 保证 Server 一定被关闭。若后台不允许 startService，退化为 stopService。
         */
        fun requestStop(context: Context) {
            val appCtx = context.applicationContext
            try {
                appCtx.startService(
                    Intent(appCtx, McpForegroundService::class.java).setAction(ACTION_STOP),
                )
            } catch (e: Exception) {
                runCatching { appCtx.stopService(Intent(appCtx, McpForegroundService::class.java)) }
            }
        }
    }
}
