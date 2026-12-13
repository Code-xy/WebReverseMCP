package com.webreverse.mcp.keepalive

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import com.webreverse.mcp.WebReverseApp
import com.webreverse.mcp.mcp.McpForegroundService
import java.util.concurrent.TimeUnit

/**
 * 【P1】Server 复活兜底 Worker。
 *
 * 背景：`McpForegroundService` 的 START_STICKY 依赖系统重启服务，但在部分 ROM
 * （实测 MIUI/Android 13）上，进程被 `kill -9` 这类外部强杀后，系统并不会排重启计划
 * ——此时若用户不回到 App，Server 就一直是断的。
 *
 * WorkManager 由系统调度（JobScheduler/AlarmManager），**即使应用进程已死，
 * 系统也会拉起进程来执行本 Worker**，因此它是"进程被强杀后无人干预"场景的
 * 最后一道兜底：
 *   期望运行 == true  且  Server 当前不在跑  →  拉起前台服务（服务内部会启动 Server）
 *
 * 幂等：正常运行时 isRunning() 为 true，直接返回，不做任何事。
 */
class ServerReviveWorker(
    appContext: Context,
    params: WorkerParameters,
) : Worker(appContext, params) {

    override fun doWork(): Result {
        val ctx = applicationContext
        val container = runCatching { (ctx as WebReverseApp).container }.getOrNull()
            ?: return Result.success()

        // 用户已显式停止 → 什么都不做
        if (!container.mcpServerManager.shouldAutoRun()) return Result.success()

        // Server 还活着 → 什么都不做
        if (container.mcpServerManager.isRunning()) return Result.success()

        // 期望运行但没在跑 → 拉起前台服务（onStartCommand 里会启动 Server）
        runCatching { McpForegroundService.start(ctx) }
        return Result.success()
    }

    companion object {
        private const val UNIQUE_WORK = "wr_server_revive"

        /** WorkManager 周期任务的最小间隔是 15 分钟 */
        private const val INTERVAL_MINUTES = 15L

        /** 首次延迟，避免与启动流程抢资源 */
        private const val INITIAL_DELAY_MINUTES = 2L

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<ServerReviveWorker>(
                INTERVAL_MINUTES,
                TimeUnit.MINUTES,
            )
                .setInitialDelay(INITIAL_DELAY_MINUTES, TimeUnit.MINUTES)
                .setConstraints(
                    Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.NOT_REQUIRED)
                        .build(),
                )
                .build()

            WorkManager.getInstance(context.applicationContext)
                .enqueueUniquePeriodicWork(
                    UNIQUE_WORK,
                    ExistingPeriodicWorkPolicy.KEEP,
                    request,
                )
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context.applicationContext).cancelUniqueWork(UNIQUE_WORK)
        }
    }
}
