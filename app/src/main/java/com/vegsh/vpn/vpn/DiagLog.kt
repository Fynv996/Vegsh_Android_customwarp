package com.vegsh.vpn.vpn

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 诊断记录器：把智能分流 / DNS 代理的运行状态写到用户可见的位置。
 *
 * ## 为什么需要它
 *
 * 之前排查「国外站点超时」时，连续三轮判断都靠静态推断（读符号表、读源码），
 * 结果两次被源码推翻一次被推翻得更彻底 —— 根因是**拿不到运行时证据**：
 * 本应用被 addDisallowedApplication 排到 VPN 之外没问题，但 adb / Shizuku
 * 都读不到它的 logcat，也就没人能确认 DnsSplitProxy 到底有没有启动、
 * bindSocket 有没有成功。
 *
 * 所以这里把关键事件同时留两份：
 *
 * 1. **内存环形缓冲**（[lines]）：全程保留最近 [MAX_LINES] 条，供「导出诊断」按钮取用；
 * 2. **直接写盘**：每条事件追加到 Download 下的文件，进程被杀也不丢。
 *
 * ## 落盘位置为什么用 MediaStore
 *
 * targetSdk 34 走分区存储，直接 `File("/sdcard/Download/...")` 写不了。
 * MediaStore 插入 Download 集合是唯一不申请任何存储权限、
 * 又能在文件管理器里看到的正规做法。
 *
 * 文件名固定为 `vegsh-dns-diag.txt`，每次导出覆盖，避免堆一堆文件。
 */
object DiagLog {
    private const val TAG = "VegshDiag"

    /** 导出文件名。固定在 Download，覆盖写。 */
    const val FILE_NAME = "vegsh-dns-diag.txt"

    /** 内存里最多保留多少条。 */
    private const val MAX_LINES = 800

    /** 落盘节流：两条日志之间至少间隔这么久，避免高频查询把 IO 打满。 */
    private const val FLUSH_INTERVAL_MS = 1500L

    private val lock = Any()

    /** 单独一把写盘锁：DNS 查询线程各自独立，多个线程会同时 logNow/maybeFlush，
     *  必须串行化「覆盖同一个 uri」的动作，否则并发 openOutputStream 会互相截断。 */
    private val ioLock = Any()
    private val lines = ArrayList<String>(MAX_LINES)
    private val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    private var appContext: Context? = null
    private var lastFlushAt = 0L
    private var droppedSinceFlush = 0

    /** 在 Service / Activity 起来时调用一次，后续写盘才能用。 */
    fun init(context: Context) {
        if (appContext == null) {
            appContext = context.applicationContext
        }
    }

    /**
     * 记一条。线程安全，任何线程可调。
     *
     * @param tag 归类，例如 "dns" / "bind" / "split"
     */
    fun log(tag: String, msg: String) {
        val line = "${fmt.format(Date())} [$tag] $msg"
        synchronized(lock) {
            if (lines.size >= MAX_LINES) {
                lines.removeAt(0)
            }
            lines.add(line)
        }
        Log.i(TAG, line)
        // 立即尝试落盘，但受节流限制；重要事件可用 [logNow] 绕过。
        maybeFlush()
    }

    /** 不受节流限制地立刻落盘，用于「代理启动 / 绑定失败」这类关键事件。 */
    fun logNow(tag: String, msg: String) {
        val line = "${fmt.format(Date())} [$tag] $msg"
        synchronized(lock) {
            if (lines.size >= MAX_LINES) {
                lines.removeAt(0)
            }
            lines.add(line)
            lastFlushAt = 0L
        }
        Log.i(TAG, line)
        val file = writeAll()
        if (file == null) {
            Log.w(TAG, "诊断文件写入失败")
        }
    }

    /** 取当前全部内容（导出用）。 */
    fun dump(): String = synchronized(lock) { lines.joinToString("\n") }

    /** 清空缓冲（新一轮诊断）。 */
    fun reset() {
        synchronized(lock) {
            lines.clear()
            droppedSinceFlush = 0
            lastFlushAt = 0L
        }
    }

    /**
     * 把当前缓冲整体写到 Download/vegsh-dns-diag.txt。
     *
     * 注意：这里**不在锁内**做 IO。否则用户点导出时，DNS 线程的 log()
     * 会被写文件的 IO 阻塞，导致 DNS 查询超时——诊断本身把问题放大。
     * @return 写入的显示名；失败返回 null。
     */
    fun export(): String? = writeAll()

    private fun maybeFlush() {
        val now = System.currentTimeMillis()
        synchronized(lock) {
            if (now - lastFlushAt < FLUSH_INTERVAL_MS) {
                droppedSinceFlush++
                return
            }
            lastFlushAt = now
        }
        writeAll()
    }

    /**
     * 拍快照 + 落盘。实际 IO 在 [writeSnapshot] 里由 ioLock 串行化。
     */
    private fun writeAll(): String? {
        val ctx = appContext ?: return null
        val snapshot = synchronized(lock) { lines.toList() }
        return try {
            writeSnapshot(ctx, snapshot)
        } catch (t: Throwable) {
            Log.w(TAG, "写诊断文件失败：${t.javaClass.simpleName} ${t.message}")
            null
        }
    }

    /** 真正落盘。整段串行化，并用 temp+rename/覆盖写避免半截文件。 */
    private fun writeSnapshot(ctx: Context, snapshot: List<String>): String? = synchronized(ioLock) {
        val body = buildString {
            appendLine("===== Vegsh 诊断报告 =====")
            appendLine("时间: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())}")
            appendLine("应用: ${ctx.packageName}")
            appendLine("设备: ${Build.MANUFACTURER} ${Build.MODEL} / Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            appendLine("记录条数: ${snapshot.size}")
            appendLine("==========================")
            appendLine()
            for (l in snapshot) {
                appendLine(l)
            }
        }
        val bytes = body.toByteArray(Charsets.UTF_8)

        // 首选 MediaStore：无需任何权限，文件管理器可见，外部进程也能读。
        runCatching { return writeViaMediaStore(ctx, bytes) }

        // 退化方案：应用专属外部目录（adb 可读，但普通文件管理器看不到）。
        runCatching {
            val dir = ctx.getExternalFilesDir(null) ?: return@runCatching
            val f = File(dir, FILE_NAME)
            f.writeBytes(bytes)
            return f.absolutePath
        }

        return null
    }

    private fun writeViaMediaStore(ctx: Context, bytes: ByteArray): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            // Q 以下没有 RELATIVE_PATH / IS_PENDING，靠权限，不在这里处理。
            return null
        }
        val resolver = ctx.contentResolver
        val collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI

        // 先找已存在的同名文件，存在就覆盖，避免越积越多。
        var uri = resolver.query(
            collection,
            arrayOf(MediaStore.Downloads._ID),
            "${MediaStore.Downloads.DISPLAY_NAME}=?",
            arrayOf(FILE_NAME),
            "${MediaStore.Downloads._ID} DESC"
        )?.use { c -> if (c.moveToFirst()) {
            android.content.ContentUris.withAppendedId(collection, c.getLong(0))
        } else {
            null
        } }

        if (uri == null) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, FILE_NAME)
                put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            uri = resolver.insert(collection, values) ?: return null
        }

        val target: android.net.Uri = uri ?: return null
        resolver.openOutputStream(target, "wt")?.use { it.write(bytes) } ?: return null

        runCatching {
            val done = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
            resolver.update(target, done, null, null)
        }
        return FILE_NAME
    }
}