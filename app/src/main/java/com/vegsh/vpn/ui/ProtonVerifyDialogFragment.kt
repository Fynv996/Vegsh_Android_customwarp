package com.vegsh.vpn.ui

import android.annotation.SuppressLint
import android.content.DialogInterface
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.fragment.app.DialogFragment
import androidx.lifecycle.lifecycleScope
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import com.google.gson.Gson
import com.google.gson.JsonParser
import com.vegsh.vpn.R
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.ProtonHumanVerificationChallenge
import com.vegsh.vpn.data.WarpWebProxyRequest
import com.vegsh.vpn.data.WireGuardNativeConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URLEncoder
import java.util.concurrent.atomic.AtomicBoolean

class ProtonVerifyDialogFragment : DialogFragment() {

    private var webView: WebView? = null
    private var progressBar: ProgressBar? = null
    private var tvSubtitle: TextView? = null
    private var layoutError: LinearLayout? = null
    private var tvErrorMsg: TextView? = null

    private val completed = AtomicBoolean(false)
    private var proxyOverrideApplied = false
    private var proxyStarted = false
    private var verifyUrl: String = ""
    private var warpConfig: WireGuardNativeConfig? = null
    private var reusedPrimaryKey: Boolean = false

    var onVerified: ((solvedToken: String, solvedType: String) -> Unit)? = null
    var onCancelled: (() -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val args = requireArguments()
        val token = args.getString(ARG_TOKEN).orEmpty()
        val methods = args.getString(ARG_METHODS).orEmpty().ifBlank { "captcha" }
        val rawWebUrl = args.getString(ARG_WEB_URL).orEmpty()
        reusedPrimaryKey = args.getBoolean(ARG_REUSED_PRIMARY, false)
        val wgJson = args.getString(ARG_WARP_CFG_JSON).orEmpty()
        if (wgJson.isNotBlank()) {
            warpConfig = runCatching {
                Gson().fromJson(wgJson, WireGuardNativeConfig::class.java)
            }.getOrNull()
        }
        verifyUrl = buildEmbedVerifyUrl(rawWebUrl, token, methods)
        isCancelable = true
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        dialog?.requestWindowFeature(Window.FEATURE_NO_TITLE)
        return inflater.inflate(R.layout.dialog_proton_verify, container, false)
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)

        tvSubtitle = view.findViewById(R.id.tvVerifySubtitle)
        progressBar = view.findViewById(R.id.progressVerify)
        layoutError = view.findViewById(R.id.layoutVerifyError)
        tvErrorMsg = view.findViewById(R.id.tvVerifyErrorMsg)
        val btnReload = view.findViewById<Button>(R.id.btnVerifyReload)
        val btnClose = view.findViewById<Button>(R.id.btnVerifyClose)
        val btnRetry = view.findViewById<Button>(R.id.btnVerifyRetry)
        val wv = view.findViewById<WebView>(R.id.webViewProtonVerify)
        webView = wv

        configureWebView(wv)

        btnClose.setOnClickListener { dismissAllowingStateLoss() }
        btnReload.setOnClickListener { startProxyAndLoad(forceRestartProxy = false) }
        btnRetry.setOnClickListener { startProxyAndLoad(forceRestartProxy = true) }

        startProxyAndLoad(forceRestartProxy = true)
    }

    override fun onStart() {
        super.onStart()
        dialog?.window?.let { win ->
            val dm = resources.displayMetrics
            val width = (dm.widthPixels * 0.94f).toInt()
            val height = (dm.heightPixels * 0.86f).toInt()
            win.setLayout(width, height)
            win.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView(wv: WebView) {
        val cm = CookieManager.getInstance()
        cm.setAcceptCookie(true)
        cm.setAcceptThirdPartyCookies(wv, true)
        cm.removeAllCookies(null)

        wv.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            useWideViewPort = true
            loadWithOverviewMode = true
            setSupportZoom(false)
            builtInZoomControls = false
            displayZoomControls = false
            javaScriptCanOpenWindowsAutomatically = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            cacheMode = WebSettings.LOAD_NO_CACHE
        }

        wv.addJavascriptInterface(VerifyJsBridge(), "VegshVerifyBridge")

        wv.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                if (newProgress >= 95) {
                    progressBar?.visibility = View.INVISIBLE
                }
            }
        }

        wv.webViewClient = object : WebViewClient() {
            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                progressBar?.visibility = View.VISIBLE
                layoutError?.visibility = View.GONE
                view?.evaluateJavascript(INJECTED_MESSAGE_BRIDGE_JS, null)
            }

            override fun onPageCommitVisible(view: WebView?, url: String?) {
                view?.evaluateJavascript(INJECTED_MESSAGE_BRIDGE_JS, null)
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                progressBar?.visibility = View.INVISIBLE
                view?.evaluateJavascript(INJECTED_MESSAGE_BRIDGE_JS, null)
            }

            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?
            ): Boolean {
                val uri = request?.url ?: return false
                val scheme = uri.scheme?.lowercase().orEmpty()
                return scheme != "http" && scheme != "https"
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                if (request?.isForMainFrame == true) {
                    val desc = error?.description?.toString().orEmpty().ifBlank { "网络连接异常" }
                    showErrorState("验证页面加载失败：$desc\n请点击下方重试（如使用 WARP，请确认 WARP 节点可用）。")
                }
            }
        }
    }

    private fun startProxyAndLoad(forceRestartProxy: Boolean) {
        layoutError?.visibility = View.GONE
        progressBar?.visibility = View.VISIBLE

        val cfg = warpConfig
        if (!forceRestartProxy && proxyOverrideApplied) {
            tvSubtitle?.text = "正在刷新官方人机验证页面…"
            webView?.loadUrl(verifyUrl)
            return
        }

        if (cfg == null) {
            tvSubtitle?.text = "正在加载 Proton 官方人机验证页面（直连）…"
            webView?.loadUrl(verifyUrl)
            return
        }

        tvSubtitle?.text = "正在建立本地 WARP 网页代理（确保国内可正常打开验证页）…"
        viewLifecycleOwner.lifecycleScope.launch {
            val proxyResp = withContext(Dispatchers.IO) {
                NativeVpnCore.startWarpWebProxyParsed(
                    WarpWebProxyRequest(
                        useWarp = true,
                        reusedPrimaryKey = reusedPrimaryKey,
                        warpConfig = cfg
                    )
                )
            }
            if (!isAdded || view == null) return@launch

            if (proxyResp.ok && proxyResp.port > 0) {
                proxyStarted = true
                val route = proxyResp.routeDesc.ifBlank { "WARP" }
                if (WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
                    val proxyConfig = ProxyConfig.Builder()
                        .addProxyRule("http://127.0.0.1:${proxyResp.port}")
                        .build()
                    val executor = ContextCompat.getMainExecutor(requireContext())
                    try {
                        ProxyController.getInstance().setProxyOverride(proxyConfig, executor) {
                            if (!isAdded || view == null) return@setProxyOverride
                            proxyOverrideApplied = true
                            tvSubtitle?.text = "已通过 $route 加载 · 请完成下方人机验证，完成后自动继续注册"
                            webView?.loadUrl(verifyUrl)
                        }
                    } catch (t: Throwable) {
                        tvSubtitle?.text = "代理设置降级为直连（${t.message}），正在加载验证页…"
                        webView?.loadUrl(verifyUrl)
                    }
                } else {
                    tvSubtitle?.text = "当前系统 WebView 不支持内置代理，尝试直连加载验证页…"
                    webView?.loadUrl(verifyUrl)
                }
            } else {
                tvSubtitle?.text = "WARP 代理启动失败（${proxyResp.error}），尝试直连加载验证页…"
                webView?.loadUrl(verifyUrl)
            }
        }
    }

    private fun showErrorState(msg: String) {
        progressBar?.visibility = View.INVISIBLE
        tvErrorMsg?.text = msg
        layoutError?.visibility = View.VISIBLE
    }

    private inner class VerifyJsBridge {
        @JavascriptInterface
        fun onMessage(rawJson: String?) {
            if (rawJson.isNullOrBlank()) return
            val act = activity ?: return
            act.runOnUiThread {
                handleProtonVerifyMessage(rawJson)
            }
        }
    }

    private fun handleProtonVerifyMessage(rawJson: String) {
        try {
            val root = JsonParser.parseString(rawJson).asJsonObject
            val type = root.get("type")?.asString.orEmpty()
            when (type) {
                "HUMAN_VERIFICATION_SUCCESS" -> {
                    val payload = root.getAsJsonObject("payload")
                    val solvedToken = payload?.get("token")?.asString.orEmpty().trim()
                    val solvedType = payload?.get("type")?.asString.orEmpty().trim().ifBlank { "captcha" }
                    if (solvedToken.isNotBlank() && completed.compareAndSet(false, true)) {
                        tvSubtitle?.text = "人机验证已通过，正在自动完成注册…"
                        val cb = onVerified
                        val hostAct = activity
                        val needStopProxy = proxyStarted
                        proxyStarted = false
                        cleanupWebViewAndOverrideOnly()
                        dismissAllowingStateLoss()
                        if (needStopProxy) {
                            Thread {
                                NativeVpnCore.stopWarpWebProxySafe()
                                if (hostAct != null && !hostAct.isFinishing) {
                                    hostAct.runOnUiThread { cb?.invoke(solvedToken, solvedType) }
                                } else {
                                    cb?.invoke(solvedToken, solvedType)
                                }
                            }.start()
                        } else {
                            cb?.invoke(solvedToken, solvedType)
                        }
                    }
                }
                "LOADED", "RESIZE" -> {
                    progressBar?.visibility = View.INVISIBLE
                }
                "CLOSE" -> {
                    dismissAllowingStateLoss()
                }
                "ERROR", "NOTIFICATION" -> {
                    val text = root.getAsJsonObject("payload")?.get("text")?.asString.orEmpty()
                    if (text.isNotBlank()) {
                        tvSubtitle?.text = text
                    }
                }
            }
        } catch (_: Throwable) {
            // Ignore non-JSON or unrelated postMessage events
        }
    }

    private fun cleanupWebViewAndOverrideOnly() {
        webView?.let { wv ->
            runCatching {
                wv.stopLoading()
                wv.removeJavascriptInterface("VegshVerifyBridge")
                wv.loadUrl("about:blank")
                wv.destroy()
            }
        }
        webView = null

        if (proxyOverrideApplied && WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            proxyOverrideApplied = false
            val ctx = context
            if (ctx != null) {
                runCatching {
                    ProxyController.getInstance().clearProxyOverride(
                        ContextCompat.getMainExecutor(ctx)
                    ) {}
                }
            } else {
                runCatching {
                    ProxyController.getInstance().clearProxyOverride({ r -> r.run() }) {}
                }
            }
        }
    }

    private fun cleanupResources() {
        cleanupWebViewAndOverrideOnly()

        if (proxyStarted) {
            proxyStarted = false
            Thread { NativeVpnCore.stopWarpWebProxySafe() }.start()
        }
    }

    override fun onDestroyView() {
        cleanupResources()
        progressBar = null
        tvSubtitle = null
        layoutError = null
        tvErrorMsg = null
        super.onDestroyView()
    }

    override fun onDismiss(dialog: DialogInterface) {
        super.onDismiss(dialog)
        if (completed.compareAndSet(false, true)) {
            onCancelled?.invoke()
        }
    }

    companion object {
        const val TAG = "ProtonVerifyDialog"
        private const val ARG_TOKEN = "arg_token"
        private const val ARG_METHODS = "arg_methods"
        private const val ARG_WEB_URL = "arg_web_url"
        private const val ARG_WARP_CFG_JSON = "arg_warp_cfg_json"
        private const val ARG_REUSED_PRIMARY = "arg_reused_primary"

        private const val INJECTED_MESSAGE_BRIDGE_JS = """
            (function() {
              if (window.__vegshHvListenerInstalled) return;
              window.__vegshHvListenerInstalled = true;
              window.addEventListener('message', function(event) {
                try {
                  var origin = (event && event.origin) ? String(event.origin) : '';
                  if (origin && origin.indexOf('proton.me') === -1 &&
                      origin.indexOf('protonvpn.') === -1 &&
                      origin.indexOf('protonmail.') === -1) {
                    return;
                  }
                  var data = event ? event.data : null;
                  if (!data) return;
                  var raw = (typeof data === 'string') ? data : JSON.stringify(data);
                  if (window.VegshVerifyBridge && raw) {
                    window.VegshVerifyBridge.onMessage(raw);
                  }
                } catch (e) {}
              }, false);
            })();
        """

        fun newInstance(
            challenge: ProtonHumanVerificationChallenge,
            warpConfig: WireGuardNativeConfig?,
            reusedPrimaryKey: Boolean
        ): ProtonVerifyDialogFragment {
            val f = ProtonVerifyDialogFragment()
            f.arguments = Bundle().apply {
                putString(ARG_TOKEN, challenge.token)
                putString(
                    ARG_METHODS,
                    challenge.methods.filter { it.isNotBlank() }.joinToString(",").ifBlank { "captcha" }
                )
                putString(ARG_WEB_URL, challenge.webUrl)
                if (warpConfig != null) {
                    putString(ARG_WARP_CFG_JSON, Gson().toJson(warpConfig))
                }
                putBoolean(ARG_REUSED_PRIMARY, reusedPrimaryKey)
            }
            return f
        }

        private fun buildEmbedVerifyUrl(rawWebUrl: String, token: String, methods: String): String {
            if (rawWebUrl.isNotBlank()) {
                val parsed = runCatching { Uri.parse(rawWebUrl) }.getOrNull()
                if (parsed != null && parsed.scheme == "https" && parsed.host.equals("verify.proton.me", true)) {
                    val b = parsed.buildUpon()
                    if (parsed.getQueryParameter("embed") == null) {
                        b.appendQueryParameter("embed", "true")
                    }
                    return b.build().toString()
                }
            }
            val encMethods = URLEncoder.encode(methods.ifBlank { "captcha" }, "UTF-8")
            val encToken = URLEncoder.encode(token, "UTF-8")
            return "https://verify.proton.me/?methods=$encMethods&token=$encToken&embed=true"
        }
    }
}
