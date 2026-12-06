package ir.aether.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import ir.aether.vpn.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

data class VpnRuntimeState(
    val running: Boolean = false,
    val label: String = "آماده اتصال",
    val uplinkBytes: Long = 0L,
    val downlinkBytes: Long = 0L,
    val logs: List<String> = emptyList()
)

object VpnStateStore {
    private val _state = MutableStateFlow(VpnRuntimeState())
    val state: StateFlow<VpnRuntimeState> = _state

    fun update(transform: (VpnRuntimeState) -> VpnRuntimeState) {
        _state.value = transform(_state.value)
    }

    fun appendLog(msg: String) {
        _state.value = _state.value.copy(
            logs = (_state.value.logs + msg).takeLast(80)
        )
    }
}

class AetherVpnService : VpnService() {

    companion object {
        const val ACTION_START = "ir.aether.vpn.START"
        const val ACTION_STOP = "ir.aether.vpn.STOP"
        const val EXTRA_CONFIG = "extra_config"
        const val EXTRA_LABEL = "extra_label"
        private const val CHANNEL_ID = "aether_vpn_channel"
        private const val NOTIF_ID = 3101
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var controller: CoreController? = null
    private var statsJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        val configJson = intent?.getStringExtra(EXTRA_CONFIG)
        val label = intent?.getStringExtra(EXTRA_LABEL) ?: "Aether Tunnel"
        if (configJson.isNullOrBlank()) {
            stopSelf()
            return START_NOT_STICKY
        }

        startForeground(NOTIF_ID, buildNotification("در حال اتصال به $label..."))
        scope.launch {
            startVpnInternal(configJson, label)
        }
        return START_STICKY
    }

    private suspend fun startVpnInternal(configJson: String, label: String) {
        try {
            stopCoreOnly()
            Libv2ray.initCoreEnv(filesDir.absolutePath, "")

            val builder = Builder()
                .setSession("Aether VPN")
                .setMtu(1280)
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")

            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val pfd = builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunInterface = pfd

            val callback = object : CoreCallbackHandler {
                override fun startup(): Long {
                    VpnStateStore.appendLog("[Xray] Core started: $label")
                    return 0L
                }

                override fun shutdown(): Long {
                    VpnStateStore.appendLog("[Xray] Core shutdown")
                    return 0L
                }

                override fun onEmitStatus(p0: Long, p1: String?): Long {
                    if (!p1.isNullOrBlank()) VpnStateStore.appendLog("[Xray] $p1")
                    return 0L
                }
            }

            val ctrl = Libv2ray.newCoreController(callback)
            controller = ctrl
            ctrl.startLoop(configJson, pfd.fd)

            VpnStateStore.update {
                it.copy(running = true, label = label, uplinkBytes = 0L, downlinkBytes = 0L)
            }
            updateNotification("متصل به $label")

            statsJob?.cancel()
            statsJob = scope.launch {
                while (isActive && ctrl.isRunning) {
                    delay(1500)
                    val raw = ctrl.queryAllOutboundTrafficStats()
                    parseAndAccumulateStats(raw)
                }
            }
        } catch (e: Exception) {
            VpnStateStore.appendLog("[Error] ${e.message ?: e.javaClass.simpleName}")
            stopVpn()
        }
    }

    private fun parseAndAccumulateStats(raw: String) {
        if (raw.isBlank()) return
        var upDelta = 0L
        var downDelta = 0L
        for (entry in raw.split(';')) {
            val parts = entry.split(',')
            if (parts.size == 3 && parts[0] == "proxy") {
                val v = parts[2].toLongOrNull() ?: 0L
                if (parts[1] == "uplink") upDelta += v
                if (parts[1] == "downlink") downDelta += v
            }
        }
        if (upDelta > 0 || downDelta > 0) {
            VpnStateStore.update {
                it.copy(uplinkBytes = it.uplinkBytes + upDelta, downlinkBytes = it.downlinkBytes + downDelta)
            }
        }
    }

    private fun stopCoreOnly() {
        statsJob?.cancel()
        statsJob = null
        try {
            controller?.stopLoop()
        } catch (_: Exception) {
        }
        controller = null
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
    }

    private fun stopVpn() {
        stopCoreOnly()
        VpnStateStore.update { it.copy(running = false, label = "قطع شد") }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "Aether VPN", NotificationManager.IMPORTANCE_LOW)
            nm.createNotificationChannel(ch)
        }
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, AetherVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Aether VPN")
            .setContentText(text)
            .setContentIntent(openIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "قطع اتصال", stopIntent)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    override fun onDestroy() {
        stopCoreOnly()
        scope.cancel()
        super.onDestroy()
    }
}
