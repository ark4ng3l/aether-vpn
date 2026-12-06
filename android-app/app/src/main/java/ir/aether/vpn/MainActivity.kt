package ir.aether.vpn

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import ir.aether.vpn.core.ProxyNode
import ir.aether.vpn.core.WarpRegistrar
import ir.aether.vpn.core.XrayConfigBuilder
import ir.aether.vpn.vpn.AetherVpnService
import ir.aether.vpn.vpn.VpnStateStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import libv2ray.Libv2ray
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : AppCompatActivity() {

    private val nodes = mutableListOf<ProxyNode>()
    private var warpNode: ProxyNode? = null
    private var selectedIndex = 0
    private var cleanCdnIp = ""

    private lateinit var txtStatus: TextView
    private lateinit var txtTraffic: TextView
    private lateinit var txtCoreVer: TextView
    private lateinit var txtCleanIp: TextView
    private lateinit var txtLogs: TextView
    private lateinit var btnConnect: Button
    private lateinit var chkFragment: CheckBox
    private lateinit var chkChainWarp: CheckBox
    private lateinit var edtSubUrl: EditText
    private lateinit var spinnerNodes: Spinner
    private lateinit var adapter: ArrayAdapter<String>

    private val vpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) startSelectedTunnel()
        else toast("مجوز VPN داده نشد")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        txtStatus = findViewById(R.id.txtStatus)
        txtTraffic = findViewById(R.id.txtTraffic)
        txtCoreVer = findViewById(R.id.txtCoreVer)
        txtCleanIp = findViewById(R.id.txtCleanIp)
        txtLogs = findViewById(R.id.txtLogs)
        btnConnect = findViewById(R.id.btnConnect)
        chkFragment = findViewById(R.id.chkFragment)
        chkChainWarp = findViewById(R.id.chkChainWarp)
        edtSubUrl = findViewById(R.id.edtSubUrl)
        spinnerNodes = findViewById(R.id.spinnerNodes)

        try {
            txtCoreVer.text = Libv2ray.checkVersionX()
        } catch (_: Exception) {
        }

        val prefs = getSharedPreferences("aether_prefs", Context.MODE_PRIVATE)
        prefs.getString("sub_url", null)?.let { edtSubUrl.setText(it) }
        cleanCdnIp = prefs.getString("clean_cdn_ip", "") ?: ""
        if (cleanCdnIp.isNotEmpty()) txtCleanIp.text = "Clean CDN IP: $cleanCdnIp"
        prefs.getString("saved_uris", null)?.let { saved ->
            nodes.addAll(XrayConfigBuilder.parseSubscriptionText(saved))
            warpNode = nodes.firstOrNull { it.protocol == "wireguard" }
        }

        adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, mutableListOf())
        spinnerNodes.adapter = adapter
        refreshSpinner()

        spinnerNodes.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: android.view.View?, pos: Int, id: Long) {
                selectedIndex = pos
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnConnect.setOnClickListener {
            if (VpnStateStore.state.value.running) stopVpnService()
            else requestAndStartVpn()
        }

        findViewById<Button>(R.id.btnFetchSub).setOnClickListener { fetchSubFromUrl() }
        findViewById<Button>(R.id.btnPasteClip).setOnClickListener { importFromClipboard() }
        findViewById<Button>(R.id.btnGenWarp).setOnClickListener { generateWarpAccount() }
        findViewById<Button>(R.id.btnScanCdn).setOnClickListener { scanCleanCdnIp() }
        findViewById<Button>(R.id.btnTest204).setOnClickListener { testSelected204() }

        lifecycleScope.launch {
            VpnStateStore.state.collectLatest { st ->
                if (st.running) {
                    txtStatus.text = "متصل: ${st.label}"
                    btnConnect.text = "⏹️ قطع اتصال"
                } else {
                    txtStatus.text = "وضعیت: ${st.label}"
                    btnConnect.text = "⚡ اتصال"
                }
                txtTraffic.text = "↓ ${fmtBytes(st.downlinkBytes)}   |   ↑ ${fmtBytes(st.uplinkBytes)}"
                if (st.logs.isNotEmpty()) {
                    txtLogs.text = st.logs.joinToString("\n")
                }
            }
        }
    }

    private fun requestAndStartVpn() {
        if (nodes.isEmpty()) {
            toast("ابتدا یک سرور یا WARP رایگان بسازید")
            return
        }
        val intent = VpnService.prepare(this)
        if (intent != null) vpnPermLauncher.launch(intent)
        else startSelectedTunnel()
    }

    private fun startSelectedTunnel() {
        val node = nodes.getOrNull(selectedIndex) ?: return
        val chain = if (chkChainWarp.isChecked) warpNode else null
        if (chkChainWarp.isChecked && chain == null) {
            toast("برای زنجیره ابتدا دکمه ساخت WARP رایگان را بزنید")
            return
        }
        val cfgJson = XrayConfigBuilder.buildXrayJson(
            node = node,
            enableTun = true,
            fragmentEnabled = chkFragment.isChecked,
            cleanCdnIp = cleanCdnIp,
            chainWarpNode = chain
        )
        val svcIntent = Intent(this, AetherVpnService::class.java).apply {
            action = AetherVpnService.ACTION_START
            putExtra(AetherVpnService.EXTRA_CONFIG, cfgJson)
            putExtra(AetherVpnService.EXTRA_LABEL, node.remark)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(svcIntent)
        else startService(svcIntent)
    }

    private fun stopVpnService() {
        startService(Intent(this, AetherVpnService::class.java).apply { action = AetherVpnService.ACTION_STOP })
    }

    private fun fetchSubFromUrl() {
        val urlStr = edtSubUrl.text.toString().trim()
        if (!urlStr.startsWith("http")) {
            toast("لینک سابسکریپشن معتبر وارد کنید")
            return
        }
        getSharedPreferences("aether_prefs", Context.MODE_PRIVATE).edit().putString("sub_url", urlStr).apply()
        VpnStateStore.appendLog("[Sub] Fetching $urlStr...")

        lifecycleScope.launch {
            try {
                val parsed = withContext(Dispatchers.IO) {
                    val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                        connectTimeout = 9000
                        readTimeout = 9000
                        setRequestProperty("User-Agent", "v2rayNG/1.9")
                    }
                    val text = conn.inputStream.bufferedReader().readText()
                    XrayConfigBuilder.parseSubscriptionText(text).take(60)
                }
                if (parsed.isEmpty()) {
                    toast("هیچ نودی در این سابسکریپشن یافت نشد")
                } else {
                    nodes.clear()
                    warpNode?.let { nodes.add(it) }
                    nodes.addAll(parsed)
                    saveNodes()
                    refreshSpinner()
                    toast("${parsed.size} سرور دریافت شد!")
                }
            } catch (e: Exception) {
                toast("خطا در دریافت ساب: ${e.message}")
            }
        }
    }

    private fun importFromClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val txt = cm.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
        val parsed = XrayConfigBuilder.parseSubscriptionText(txt)
        if (parsed.isEmpty()) {
            toast("کانفیگ معتبری در کلیپ‌بورد نیست")
            return
        }
        nodes.addAll(0, parsed)
        saveNodes()
        refreshSpinner()
        toast("${parsed.size} کانفیگ از کلیپ‌بورد اضافه شد")
    }

    private fun generateWarpAccount() {
        toast("در حال ثبت اکانت WARP در کلودفلر...")
        lifecycleScope.launch {
            try {
                val w = withContext(Dispatchers.IO) { WarpRegistrar.registerWarp() }
                warpNode = w
                nodes.removeAll { it.protocol == "wireguard" }
                nodes.add(0, w)
                saveNodes()
                refreshSpinner()
                spinnerNodes.setSelection(0)
                toast("اکانت WARP رایگان ساخته و انتخاب شد!")
            } catch (e: Exception) {
                toast("خطا در ثبت WARP: ${e.message}")
            }
        }
    }

    private fun scanCleanCdnIp() {
        toast("در حال اسکن TLS Clean IP...")
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) { WarpRegistrar.scanCleanCdnIps() }
            if (res.isEmpty()) {
                toast("آی‌پی تمیزی پاسخ نداد")
            } else {
                val best = res.first()
                cleanCdnIp = best.ip
                getSharedPreferences("aether_prefs", Context.MODE_PRIVATE)
                    .edit().putString("clean_cdn_ip", best.ip).apply()
                txtCleanIp.text = "Clean CDN IP: ${best.ip} (${best.latencyMs}ms • ${best.colo})"
                toast("بهترین آی‌پی: ${best.ip} (${best.latencyMs}ms)")
            }
        }
    }

    private fun testSelected204() {
        val node = nodes.getOrNull(selectedIndex) ?: run {
            toast("سروری انتخاب نشده")
            return
        }
        toast("در حال تست واقعی 204...")
        lifecycleScope.launch {
            val ms = withContext(Dispatchers.IO) {
                try {
                    val cfg = XrayConfigBuilder.buildXrayJson(
                        node = node,
                        enableTun = false,
                        fragmentEnabled = chkFragment.isChecked,
                        cleanCdnIp = cleanCdnIp
                    )
                    Libv2ray.measureOutboundDelay(cfg, "https://www.gstatic.com/generate_204")
                } catch (_: Exception) {
                    -1L
                }
            }
            if (ms > 0) {
                node.latencyMs = ms
                refreshSpinner()
                toast("پینگ واقعی 204: ${ms}ms")
            } else {
                toast("عدم پاسخ از این سرور")
            }
        }
    }

    private fun saveNodes() {
        val raw = nodes.joinToString("\n") { it.uri }
        getSharedPreferences("aether_prefs", Context.MODE_PRIVATE).edit().putString("saved_uris", raw).apply()
    }

    private fun refreshSpinner() {
        val labels = nodes.map { n ->
            val lat = n.latencyMs?.let { " [${it}ms]" } ?: ""
            "[${n.protocol.uppercase()}] ${n.remark}$lat"
        }
        adapter.clear()
        adapter.addAll(labels)
        adapter.notifyDataSetChanged()
    }

    private fun fmtBytes(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        if (bytes < 1024 * 1024) return "${bytes / 1024} KB"
        return String.format(java.util.Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
}
