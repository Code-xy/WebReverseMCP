package com.webreverse.mcp

import android.app.Application
import com.webreverse.mcp.core.common.util.Redactor
import com.webreverse.mcp.core.common.util.WorkDir
import com.webreverse.mcp.core.logging.LogCategory
import com.webreverse.mcp.di.AppContainer
import com.webreverse.mcp.keepalive.ServerReviveWorker
import com.webreverse.mcp.mcp.McpForegroundService
import com.webreverse.mcp.mcp.tools.terminal.TerminalPaths
import timber.log.Timber
import java.io.File
import java.util.Date

/**
 * 应用入口：持有全局 DI 容器。
 *
 * 【P0 增强】
 *  - 全局未捕获异常兜底：crash 落盘到 filesDir/crash/（原实现崩溃只进 logcat，
 *    且容易被后续日志冲掉，"开着开着中断"往往查不到现场）
 *  - 进程重建后恢复：若 Server 处于"期望运行"态，拉起前台服务（配合 START_STICKY
 *    与 Watchdog，形成"进程被杀 → 自动恢复"的闭环）
 *
 * 【P1 增强】
 *  - 注册 WorkManager 复活任务（[ServerReviveWorker]）：兜住"进程被强杀且用户
 *    不回到 App"的场景 —— 该场景下系统不会重启 START_STICKY 服务，只能靠
 *    WorkManager 由系统调度拉起进程。
 */
class WebReverseApp : Application() {

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        installCrashGuard()

        if (BuildConfig.DEBUG) {
            Timber.plant(Timber.DebugTree())
        }
        // 工作目录初始化（越早越好，所有文件产出统一走此目录）
        WorkDir.init(this)
        // 修复：终端路径必须在任何 TerminalEngine/UI 访问目录之前初始化，
        // 否则首次访问 TerminalPaths 会抛"IllegalStateException: 未初始化"导致启动崩溃
        // 必须在 WorkDir.init 之后——终端 HOME 现在直接取 WorkDir（设置里的存储目录），
        // 先初始化 WorkDir 才能保证终端目录读到用户自定义路径而非默认值
        TerminalPaths.init(this)
        // 敏感数据脱敏开关初始化（默认关闭，用户可手动开启）
        Redactor.init(this)
        container = AppContainer(this)
        container.logger.i(LogCategory.APP, "WebReverseMCP 启动完成")

        // P0/P1：进程重建后自愈 —— "期望运行"为真则恢复前台服务，并确保复活任务在册
        runCatching {
            if (container.mcpServerManager.shouldAutoRun()) {
                McpForegroundService.start(this)
                ServerReviveWorker.schedule(this)
            }
        }
    }

    /** 全局未捕获异常处理器：把崩溃现场落盘，便于事后定位"中断"原因。 */
    private fun installCrashGuard() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { dumpCrash(thread, throwable) }
            // 仍需交给系统默认处理，保证崩溃行为不被吞掉（否则会变成"静默退出"）
            previous?.uncaughtException(thread, throwable)
        }
    }

    private fun dumpCrash(thread: Thread, throwable: Throwable) {
        val dir = File(filesDir, "crash")
        if (!dir.exists()) dir.mkdirs()
        val file = File(dir, "crash-${System.currentTimeMillis()}.txt")
        file.writeText(
            buildString {
                appendLine("time=${Date()}")
                appendLine("thread=${thread.name}")
                appendLine("process=${packageName}")
                appendLine()
                appendLine(throwable.stackTraceToString())
            },
        )
        // 只保留最近 10 份，避免无限增长
        dir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(10)?.forEach { it.delete() }
    }
}
