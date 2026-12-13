package com.vegsh.vpn.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.vegsh.vpn.R
import com.vegsh.vpn.data.AppTheme
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.databinding.ActivityMainBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VegshVpnService
import com.vegsh.vpn.vpn.VpnRuntimeState

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    lateinit var prefsStore: PrefsStore
        private set

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVegshService()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    var pendingAutoRefreshProton: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        // 必须在 super.onCreate() 之前 setTheme，否则重建时会被 Manifest 里的默认主题覆盖回去。
        applySavedTheme()
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        prefsStore = PrefsStore(this)
        // 诊断日志尽早拿到 Context：用户可能还没连 VPN 就想导出，那时 Service 还没起。
        com.vegsh.vpn.vpn.DiagLog.init(this)
        requestNotificationPermissionIfNeeded()

        if (savedInstanceState == null) {
            switchFragment(HomeFragment(), "Vegsh", null)
        }

        binding.bottomNav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_home -> {
                    switchFragment(HomeFragment(), "Vegsh", null)
                    true
                }
                R.id.nav_warp -> {
                    switchFragment(WarpNodesFragment(), "WARP 节点", null)
                    true
                }
                R.id.nav_vpngate -> {
                    switchFragment(VpnGateFragment(), "出口连接", null)
                    true
                }
                R.id.nav_apps -> {
                    switchFragment(PerAppFragment(), "分应用代理", null)
                    true
                }
                R.id.nav_about -> {
                    switchFragment(AboutFragment(), "设置", null)
                    true
                }
                else -> false
            }
        }
        applyBeginnerMode()
    }

    override fun onStart() {
        super.onStart()
        VpnRuntimeState.isUiInForeground = true
    }

    /**
     * 应用「小白模式 / 高手模式」到界面。
     *
     * 小白模式下隐藏底部「出口连接」这一项（VpnGate / Proton / 链式路由的入口），
     * 同时主界面的传输协议选择、代理模式单选组也一并隐藏（由 HomeFragment 自己处理）。
     * 这里用 setVisible 而不是从 menu 里删，切回高手模式能原样恢复，菜单顺序也不会乱。
     */
    fun applyBeginnerMode() {
        val beginner = prefsStore.isBeginnerMode()
        val menu = binding.bottomNav.menu
        val exitItem = menu.findItem(R.id.nav_vpngate)
        exitItem?.isVisible = !beginner
        // 如果当前正停在「出口连接」页而它被隐藏了，退回到首页，避免出现「看不到但还在」的怪状态
        if (beginner && binding.bottomNav.selectedItemId == R.id.nav_vpngate) {
            binding.bottomNav.selectedItemId = R.id.nav_home
        }
    }

    override fun onResume() {
        super.onResume()
        UpdateChecker.tryResumePendingInstall(this)
    }

    override fun onStop() {
        VpnRuntimeState.isUiInForeground = false
        super.onStop()
    }

    private fun switchFragment(fragment: Fragment, title: String, subtitle: String?) {
        binding.toolbar.title = title
        binding.toolbar.subtitle = subtitle
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragmentContainer, fragment)
            .commit()
    }

    fun navigateToHome() {
        binding.bottomNav.selectedItemId = R.id.nav_home
    }

    fun navigateToExitConnections(autoRefreshProton: Boolean = false) {
        pendingAutoRefreshProton = autoRefreshProton
        if (binding.bottomNav.selectedItemId == R.id.nav_vpngate) {
            val current = supportFragmentManager.findFragmentById(R.id.fragmentContainer) as? VpnGateFragment
            if (autoRefreshProton && current != null) {
                pendingAutoRefreshProton = false
                current.triggerProtonRefreshAndExpand()
            }
        } else {
            binding.bottomNav.selectedItemId = R.id.nav_vpngate
        }
    }

    fun connectVpnNow() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVegshService()
        }
    }

    fun toggleVpnConnection() {
        val current = VpnRuntimeState.snapshot.value.state
        if (current == ConnectionState.CONNECTED ||
            current == ConnectionState.CONNECTING ||
            current == ConnectionState.STOPPING
        ) {
            stopVegshService()
            return
        }
        connectVpnNow()
    }

    private fun startVegshService() {
        val intent = Intent(this, VegshVpnService::class.java).apply {
            action = VegshVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVegshService() {
        val intent = Intent(this, VegshVpnService::class.java).apply {
            action = VegshVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(
                    this,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    /** 按已保存的偏好应用主题，必须在 super.onCreate() 之前调用。 */
    private fun applySavedTheme() {
        val theme = PrefsStore(this).getTheme()
        setTheme(theme.styleRes)
    }

    /**
     * 切换主题：存下选择后重建 Activity。
     * 因为颜色全部写在 ?attr 上，重建一次就能让所有页面同时换肤。
     */
    fun applyTheme(theme: AppTheme) {
        val store = PrefsStore(this)
        if (store.getTheme() == theme) return
        store.setTheme(theme)
        recreate()
    }
}
