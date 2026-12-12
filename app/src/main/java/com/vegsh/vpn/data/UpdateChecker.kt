package com.vegsh.vpn.data

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.gson.JsonParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.FileOutputStream
import java.util.Locale
import java.util.concurrent.TimeUnit

data class UpdateCheckResult(
    val hasUpdate: Boolean,
    val currentVersion: String,
    val latestVersion: String,
    val releaseName: String,
    val releaseNotes: String,
    val releasePageUrl: String,
    val apkDownloadUrl: String,
    val apkSizeBytes: Long
)

object UpdateChecker {

    const val GITHUB_REPO_URL = "https://github.com/Fynv996/Vegsh_Android_customwarp"
    const val GITHUB_RELEASES_URL = "https://github.com/Fynv996/Vegsh_Android_customwarp/releases"
    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/Fynv996/Vegsh_Android_customwarp/releases/latest"

    private val downloadScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    @Volatile
    private var pendingInstallApk: File? = null

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    private val downloadClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    suspend fun checkLatestRelease(currentVersion: String): Result<UpdateCheckResult> =
        withContext(Dispatchers.IO) {
            runCatching {
                val request = Request.Builder()
                    .url(LATEST_RELEASE_API)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "vegsh-android/$currentVersion")
                    .get()
                    .build()

                client.newCall(request).execute().use { resp ->
                    val bodyStr = resp.body?.string().orEmpty()
                    if (resp.code == 404) {
                        throw IllegalStateException("仓库暂未发布任何 Release 版本")
                    }
                    if (!resp.isSuccessful) {
                        val hint = if (resp.code == 403) "（GitHub API 频率受限，请稍后再试）" else ""
                        throw IllegalStateException("GitHub 返回 HTTP ${resp.code}$hint")
                    }

                    val root = JsonParser.parseString(bodyStr).asJsonObject
                    val tagName = root.get("tag_name")?.asString?.trim().orEmpty()
                    if (tagName.isBlank()) {
                        throw IllegalStateException("未解析到 Release 版本号")
                    }

                    val releaseName = root.get("name")?.asString?.trim().orEmpty()
                        .ifBlank { "Vegsh $tagName" }
                    val releaseNotes = root.get("body")?.asString?.trim().orEmpty()
                        .ifBlank { "暂无更新日志，请前往 GitHub Release 页面查看详情。" }
                    val htmlUrl = root.get("html_url")?.asString?.trim().orEmpty()
                        .ifBlank { GITHUB_RELEASES_URL }

                    var apkUrl = ""
                    var apkSize = 0L
                    val assets = root.getAsJsonArray("assets")
                    if (assets != null) {
                        for (el in assets) {
                            val obj = el.asJsonObject
                            val name = obj.get("name")?.asString.orEmpty()
                            if (name.endsWith(".apk", ignoreCase = true)) {
                                apkUrl = obj.get("browser_download_url")?.asString.orEmpty()
                                apkSize = obj.get("size")?.asLong ?: 0L
                                break
                            }
                        }
                    }

                    val cleanLatest = normalizeVersion(tagName)
                    val cleanCurrent = normalizeVersion(currentVersion)
                    val hasUpdate = compareVersions(cleanLatest, cleanCurrent) > 0

                    UpdateCheckResult(
                        hasUpdate = hasUpdate,
                        currentVersion = cleanCurrent,
                        latestVersion = cleanLatest,
                        releaseName = releaseName,
                        releaseNotes = releaseNotes,
                        releasePageUrl = htmlUrl,
                        apkDownloadUrl = apkUrl,
                        apkSizeBytes = apkSize
                    )
                }
            }
        }

    fun normalizeVersion(raw: String): String {
        return raw.trim().removePrefix("v").removePrefix("V")
    }

    /**
     * Compares numeric dot-separated versions (e.g. "1.0.1" > "1.0", "1.10" > "1.2", "1.0.0" == "1.0").
     */
    fun compareVersions(v1: String, v2: String): Int {
        val parts1 = v1.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
        val parts2 = v2.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
        val maxLen = maxOf(parts1.size, parts2.size)
        for (i in 0 until maxLen) {
            val a = parts1.getOrElse(i) { 0 }
            val b = parts2.getOrElse(i) { 0 }
            if (a != b) return a.compareTo(b)
        }
        return 0
    }

    fun openUrl(context: Context, url: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            context.startActivity(intent)
        } catch (_: Throwable) {
            Toast.makeText(context, "无法打开链接：$url", Toast.LENGTH_LONG).show()
        }
    }

    fun showUpdateDialog(context: Context, result: UpdateCheckResult) {
        if (result.hasUpdate) {
            val sizeText = if (result.apkSizeBytes > 0) {
                String.format(Locale.US, " (%.2f MB)", result.apkSizeBytes / (1024.0 * 1024.0))
            } else {
                ""
            }
            val message = buildString {
                append("当前版本：v").append(result.currentVersion).append('\n')
                append("最新版本：v").append(result.latestVersion).append(sizeText).append("\n\n")
                append(result.releaseNotes)
            }
            val builder = MaterialAlertDialogBuilder(context)
                .setTitle("发现新版本 · ${result.releaseName}")
                .setMessage(message)
                .setNegativeButton("稍后再说", null)

            if (result.apkDownloadUrl.isNotBlank()) {
                builder.setPositiveButton("立即下载更新") { _, _ ->
                    downloadAndInstallApk(context, result)
                }
                builder.setNeutralButton("查看 Release") { _, _ ->
                    openUrl(context, result.releasePageUrl)
                }
            } else {
                builder.setPositiveButton("前往下载") { _, _ ->
                    openUrl(context, result.releasePageUrl)
                }
            }
            builder.show()
        } else {
            MaterialAlertDialogBuilder(context)
                .setTitle("已是最新版本")
                .setMessage(
                    "当前版本：v${result.currentVersion}\n" +
                        "GitHub 最新 Release：v${result.latestVersion}\n\n" +
                        "无需更新。"
                )
                .setPositiveButton("确定", null)
                .setNeutralButton("查看 Releases") { _, _ ->
                    openUrl(context, result.releasePageUrl)
                }
                .show()
        }
    }

    /**
     * Called from MainActivity.onResume() so that after the user enables
     * "Install unknown apps" in system settings and returns, installation opens automatically.
     */
    fun tryResumePendingInstall(context: Context) {
        val file = pendingInstallApk ?: return
        if (!file.exists() || file.length() <= 0L) {
            pendingInstallApk = null
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            return
        }
        pendingInstallApk = null
        launchSystemInstaller(context, file)
    }

    private fun downloadAndInstallApk(context: Context, result: UpdateCheckResult) {
        val appContext = context.applicationContext
        val dp = context.resources.displayMetrics.density
        val padH = (24 * dp).toInt()
        val padV = (14 * dp).toInt()

        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padH, padV, padH, padV / 2)
        }
        val tvStatus = TextView(context).apply {
            text = "正在连接 GitHub 下载更新包…"
            textSize = 13.5f
        }
        val progressBar = LinearProgressIndicator(context).apply {
            isIndeterminate = true
            max = 100
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = (12 * dp).toInt()
            }
        }
        container.addView(tvStatus)
        container.addView(progressBar)

        var activeCall: Call? = null
        var cancelledByUser = false

        val dialog = MaterialAlertDialogBuilder(context)
            .setTitle("正在下载 v${result.latestVersion}")
            .setView(container)
            .setCancelable(false)
            .setNegativeButton("取消下载") { _, _ ->
                cancelledByUser = true
                activeCall?.cancel()
            }
            .create()
        dialog.show()

        val job = downloadScope.launch {
            val downloadRes = runCatching {
                downloadApkToCache(
                    appContext = appContext,
                    url = result.apkDownloadUrl,
                    expectedBytes = result.apkSizeBytes,
                    onCallCreated = { call -> activeCall = call },
                    onProgress = { downloaded, total ->
                        downloadScope.launch {
                            if (!dialog.isShowing) return@launch
                            if (total > 0L) {
                                val pct = ((downloaded * 100L) / total).toInt().coerceIn(0, 100)
                                progressBar.isIndeterminate = false
                                progressBar.setProgressCompat(pct, true)
                                tvStatus.text = String.format(
                                    Locale.US,
                                    "已下载 %.2f MB / %.2f MB (%d%%)",
                                    downloaded / (1024.0 * 1024.0),
                                    total / (1024.0 * 1024.0),
                                    pct
                                )
                            } else {
                                progressBar.isIndeterminate = true
                                tvStatus.text = String.format(
                                    Locale.US,
                                    "已下载 %.2f MB…",
                                    downloaded / (1024.0 * 1024.0)
                                )
                            }
                        }
                    }
                )
            }

            if (dialog.isShowing) {
                runCatching { dialog.dismiss() }
            }

            if (cancelledByUser) {
                Toast.makeText(appContext, "已取消下载更新", Toast.LENGTH_SHORT).show()
                return@launch
            }

            downloadRes.onSuccess { apkFile ->
                installApk(context, apkFile)
            }.onFailure { err ->
                if (err is CancellationException) return@onFailure
                val msg = err.message ?: "网络连接中断"
                if (context is Activity && !context.isFinishing && !context.isDestroyed) {
                    MaterialAlertDialogBuilder(context)
                        .setTitle("下载更新失败")
                        .setMessage("下载 APK 失败：$msg\n\n请检查网络或开启代理后重试，也可改用浏览器下载。")
                        .setPositiveButton("重试") { _, _ ->
                            downloadAndInstallApk(context, result)
                        }
                        .setNeutralButton("浏览器下载") { _, _ ->
                            openUrl(context, result.apkDownloadUrl)
                        }
                        .setNegativeButton("关闭", null)
                        .show()
                } else {
                    Toast.makeText(appContext, "下载更新失败：$msg", Toast.LENGTH_LONG).show()
                }
            }
        }

        dialog.setOnCancelListener {
            cancelledByUser = true
            activeCall?.cancel()
            job.cancel()
        }
    }

    private suspend fun downloadApkToCache(
        appContext: Context,
        url: String,
        expectedBytes: Long,
        onCallCreated: (Call) -> Unit,
        onProgress: (downloaded: Long, total: Long) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val updateDir = File(appContext.cacheDir, "updates").apply { mkdirs() }
        val tempFile = File(updateDir, "vegsh-update.apk.part")
        val targetFile = File(updateDir, "vegsh-update.apk")
        if (tempFile.exists()) tempFile.delete()

        val request = Request.Builder()
            .url(url)
            .header("User-Agent", "vegsh-android-updater")
            .get()
            .build()

        val call = downloadClient.newCall(request)
        onCallCreated(call)

        try {
            call.execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw IllegalStateException("服务器返回 HTTP ${resp.code}")
                }
                val body = resp.body ?: throw IllegalStateException("下载响应体为空")
                val totalBytes = body.contentLength().takeIf { it > 0L } ?: expectedBytes

                var downloaded = 0L
                var lastEmitMs = 0L
                onProgress(0L, totalBytes)

                body.byteStream().use { input ->
                    FileOutputStream(tempFile).use { output ->
                        val buffer = ByteArray(16 * 1024)
                        while (true) {
                            val read = input.read(buffer)
                            if (read == -1) break
                            output.write(buffer, 0, read)
                            downloaded += read
                            val now = SystemClock.elapsedRealtime()
                            if (now - lastEmitMs >= 100L) {
                                lastEmitMs = now
                                onProgress(downloaded, totalBytes)
                            }
                        }
                        output.flush()
                    }
                }
                onProgress(downloaded, totalBytes)
                if (downloaded <= 0L) {
                    throw IllegalStateException("下载的安装包为空")
                }
            }

            if (targetFile.exists()) targetFile.delete()
            if (!tempFile.renameTo(targetFile)) {
                tempFile.copyTo(targetFile, overwrite = true)
                tempFile.delete()
            }
            targetFile
        } catch (t: Throwable) {
            runCatching { tempFile.delete() }
            throw t
        }
    }

    private fun installApk(context: Context, apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            pendingInstallApk = apkFile
            if (context is Activity && !context.isFinishing && !context.isDestroyed) {
                MaterialAlertDialogBuilder(context)
                    .setTitle("需要「安装未知应用」权限")
                    .setMessage("更新包已下载完成。请先在系统设置中允许 Vegsh 安装未知应用，开启后返回应用将自动打开安装界面。")
                    .setPositiveButton("前往开启") { _, _ ->
                        try {
                            val intent = Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:${context.packageName}")
                            )
                            context.startActivity(intent)
                        } catch (_: Throwable) {
                            Toast.makeText(
                                context,
                                "请手动前往系统设置允许 Vegsh 安装未知应用",
                                Toast.LENGTH_LONG
                            ).show()
                        }
                    }
                    .setNeutralButton("已开启，立即安装") { _, _ ->
                        pendingInstallApk = null
                        launchSystemInstaller(context, apkFile)
                    }
                    .setNegativeButton("取消") { _, _ ->
                        pendingInstallApk = null
                    }
                    .show()
            } else {
                Toast.makeText(
                    context,
                    "请先在系统设置中允许 Vegsh 安装未知应用",
                    Toast.LENGTH_LONG
                ).show()
            }
            return
        }
        launchSystemInstaller(context, apkFile)
    }

    private fun launchSystemInstaller(context: Context, apkFile: File) {
        try {
            val apkUri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(apkUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        } catch (t: Throwable) {
            Toast.makeText(
                context,
                "打开安装界面失败：${t.message ?: "请检查安装权限"}",
                Toast.LENGTH_LONG
            ).show()
        }
    }
}
