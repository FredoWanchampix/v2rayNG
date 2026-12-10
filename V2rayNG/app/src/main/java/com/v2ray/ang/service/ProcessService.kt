package com.v2ray.ang.service

import android.content.Context
import com.v2ray.ang.AppConfig
import com.v2ray.ang.util.LogUtil
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Обёртка над одним внешним процессом.
 *
 * Потокобезопасность: [process] читается и пишется только под [lock]. Раньше
 * поле было обычным var без синхронизации, и [stopProcess] мог увидеть
 * устаревшее null или промахнуться в окне между start() и присваиванием.
 */
class ProcessService {
    @Volatile
    private var process: Process? = null
    private val lock = Any()

    /**
     * Runs a process with the given command.
     * @param context The context.
     * @param cmd The command to run.
     */
    fun runProcess(context: Context, cmd: MutableList<String>) {
        LogUtil.i(AppConfig.TAG, cmd.toString())

        val started = try {
            ProcessBuilder(cmd)
                .redirectErrorStream(true)
                .directory(context.filesDir)
                .start()
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to start process", e)
            return
        }

        // Предыдущий процесс не оставляем сиротой: повторный старт его заменяет.
        val previous = synchronized(lock) {
            val old = process
            process = started
            old
        }
        previous?.let { runCatching { it.destroy() } }

        CoroutineScope(Dispatchers.IO).launch {
            // Захваченный экземпляр, а не поле: новый запуск не должен
            // заставлять эту корутину ждать ЧУЖОЙ процесс.
            started.waitFor()
            LogUtil.i(AppConfig.TAG, "runProcess exited")
        }
        LogUtil.i(AppConfig.TAG, started.toString())
    }

    /**
     * Stops the running process.
     */
    fun stopProcess() {
        val running = synchronized(lock) {
            val current = process
            process = null
            current
        }
        try {
            LogUtil.i(AppConfig.TAG, "runProcess destroy")
            running?.destroy()
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to destroy process", e)
        }
    }
}