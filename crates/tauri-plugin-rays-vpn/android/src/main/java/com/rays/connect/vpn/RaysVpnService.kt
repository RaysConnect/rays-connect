package com.rays.connect.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.content.pm.ServiceInfo
import androidx.core.app.ServiceCompat
import org.json.JSONObject
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

internal object VpnServiceState {
    const val STOPPED = "stopped"
    const val STARTING = "starting"
    const val RUNNING = "running"
    const val STOPPING = "stopping"
    const val FAILED = "failed"

    private val nextGeneration = AtomicLong(1)
    @Volatile var generation: Long = 0
        private set
    @Volatile var state: String = STOPPED
        private set
    @Volatile var error: String? = null
        private set
    private var teardownComplete = true

    @Synchronized fun begin(): Long? {
        if (state == STARTING || state == RUNNING || state == STOPPING) return null
        if (state == FAILED && !teardownComplete) return null
        generation = nextGeneration.getAndIncrement()
        state = STARTING
        error = null
        teardownComplete = false
        return generation
    }

    @Synchronized fun transition(expected: Long, next: String, failure: String? = null): Boolean {
        if (generation != expected) return false
        if (state == STOPPING && next != STOPPED && next != FAILED) return false
        state = next
        error = failure
        if (next == FAILED) teardownComplete = false
        if (next == STOPPED) teardownComplete = true
        return true
    }

    @Synchronized fun completeFailedTeardown(expected: Long): Boolean {
        if (generation != expected || state != FAILED) return false
        teardownComplete = true
        return true
    }

    @Synchronized fun cleanupPending(): Boolean =
        state == STOPPING || (state == FAILED && !teardownComplete)

    @Synchronized fun shouldDispatchStop(expected: Long): Boolean {
        if (generation != expected) return false
        return when (state) {
            STOPPED, STOPPING -> false
            FAILED -> !teardownComplete
            else -> true
        }
    }

    @Synchronized fun resetForTest() {
        generation = 0
        state = STOPPED
        error = null
        teardownComplete = true
    }

    fun snapshot(): Pair<String, String?> = state to error
}

internal data class VpnStartConfig(
    val socksAddr: String,
    val dnsResolver: String,
    val ipv6Enabled: Boolean,
    val mtu: Int,
    val generation: Long,
    val applicationPolicy: String = "all",
    val applications: List<String> = emptyList(),
)

class RaysVpnService : VpnService() {
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "rays-vpn-service").apply { isDaemon = true }
    }
    @Volatile private var activeGeneration = 0L
    @Volatile private var activeStartId = 0
    @Volatile private var bridgeSession = 0L
    @Volatile private var monitor: Thread? = null
    private var tunnel: ParcelFileDescriptor? = null
    @Volatile private var activeMode = "vpn"

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            val wanted = ConnectionControl.preferences(this).getBoolean("running", false)
            if (wanted && (ConnectionControl.mode(this) != "vpn" || VpnService.prepare(this) == null)) {
                ConnectionControl.start(this)
                return START_STICKY
            }
            stopSelf(startId)
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_STOP -> {
                val requested = intent.getLongExtra(EXTRA_GENERATION, 0)
                if (requested > 0L && requested == VpnServiceState.generation && requested == activeGeneration) {
                    // ACTION_STOP is itself a new service start. stopSelfResult
                    // must use this latest startId, not only the earlier
                    // ACTION_START id, or Android keeps the VpnService running.
                    activeStartId = startId
                    ConnectionControl.preferences(this).edit().putBoolean("running", false).commit()
                    VpnServiceState.transition(activeGeneration, VpnServiceState.STOPPING)
                    NativeBridge.cancelStart(requested)
                    ConnectionControl.refresh(this)
                    worker.execute { stopVpn(requested, startId) }
                }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val config = VpnStartConfig(
                    socksAddr = intent.getStringExtra(EXTRA_SOCKS).orEmpty(),
                    dnsResolver = intent.getStringExtra(EXTRA_DNS).orEmpty(),
                    ipv6Enabled = intent.getBooleanExtra(EXTRA_IPV6, false),
                    mtu = intent.getIntExtra(EXTRA_MTU, 1500),
                    generation = intent.getLongExtra(EXTRA_GENERATION, 0),
                    applicationPolicy = intent.getStringExtra(EXTRA_APP_POLICY) ?: "all",
                    applications = intent.getStringArrayExtra(EXTRA_APPLICATIONS)?.toList() ?: emptyList(),
                )
                if (config.generation == 0L || config.generation != VpnServiceState.generation) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                if (activeGeneration == config.generation
                    && (VpnServiceState.snapshot().first == VpnServiceState.STARTING
                        || VpnServiceState.snapshot().first == VpnServiceState.RUNNING)
                ) return START_STICKY
                activeGeneration = config.generation
                activeStartId = startId
                activeMode = ConnectionControl.mode(this)
                ConnectionControl.preferences(this).edit().putBoolean("running", true).putString("dns", config.dnsResolver).apply()
                val foregroundType = if (Build.VERSION.SDK_INT >= 34) {
                    if (activeMode == "socks") ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
                } else 0
                try {
                    ServiceCompat.startForeground(this, NOTIFICATION_ID, notification("Connecting..."), foregroundType)
                } catch (error: Exception) {
                    ConnectionControl.preferences(this).edit().putBoolean("running", false).commit()
                    VpnServiceState.transition(config.generation, VpnServiceState.FAILED, error.message ?: "Android did not allow a background connection")
                    VpnServiceState.completeFailedTeardown(config.generation)
                    ConnectionControl.refresh(this)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                ConnectionControl.refresh(this)
                worker.execute { startVpn(config, startId) }
                return START_STICKY
            }
            else -> {
                VpnServiceState.transition(activeGeneration, VpnServiceState.FAILED, "Missing VPN start configuration")
                stopSelf(startId)
                return START_NOT_STICKY
            }
        }
    }

    private fun startVpn(config: VpnStartConfig, startId: Int) {
        try {
            if (config.generation != activeGeneration || config.generation != VpnServiceState.generation) return
            // The service serializes generations. Tear down an older bridge
            // before establishing a replacement TUN so no handle is orphaned.
            monitor?.interrupt()
            monitor = null
            if (!stopBridge()) throw IllegalStateException("Previous VPN bridge did not stop cleanly")
            closeTunnel()
            val saved = JSONObject(NativeBridge.startClient(applicationInfo.dataDir, config.generation))
            activeMode = saved.getString("mode")
            if (VpnServiceState.snapshot().first == VpnServiceState.STOPPING) {
                stopVpn(config.generation)
                return
            }
            if (activeMode == "socks") {
                if (VpnServiceState.transition(config.generation, VpnServiceState.RUNNING)) {
                    getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification("SOCKS proxy is active"))
                    ConnectionControl.refresh(this)
                    monitor = Thread({ monitorBridge(config.generation, 0) }, "rays-proxy-monitor").apply { isDaemon = true; start() }
                }
                return
            }
            if (VpnService.prepare(this) != null) throw IllegalStateException("Open Rays Connect to authorize VPN access")
            val builder = Builder()
                .setSession("Rays Connect")
                .setMtu(config.mtu)
                .addAddress("10.0.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(DNS_SINK)
            val appPolicy = ApplicationRoutingPolicy.create(saved.getString("applicationPolicy"), saved.getJSONArray("applications").let { array -> (0 until array.length()).map { array.getString(it) } }, packageName)
            // Android permits an allowed OR disallowed list, never both. In
            // include mode Rays itself is absent from the allowlist. Otherwise
            // its sockets are explicitly excluded to prevent carrier recursion.
            if (appPolicy.mode == "include") {
                appPolicy.applications.forEach { builder.addAllowedApplication(it) }
            } else {
                builder.addDisallowedApplication(packageName)
                appPolicy.applications.forEach { builder.addDisallowedApplication(it) }
            }
            if (config.ipv6Enabled) {
                builder.addAddress("fd00:7261:7973::1", 128)
                    .addRoute("::", 0)
            }
            val established = builder.establish()
                ?: throw IllegalStateException("Android did not establish the VPN interface")
            tunnel = established

            // JNI duplicates this borrowed descriptor. Keep the service-owned
            // PFD open for the full VPN lifetime; closeTunnel() releases it
            // during stop, revoke, or startup-failure cleanup.
            val session = NativeBridge.start(
                established.fd,
                config.socksAddr,
                config.dnsResolver,
                config.ipv6Enabled,
                config.mtu,
            )
            if (session <= 0L) throw IllegalStateException("VPN packet bridge did not start")
            if (config.generation != activeGeneration || config.generation != VpnServiceState.generation) {
                try {
                    NativeBridge.stop(session)
                } finally {
                    closeTunnel()
                }
                return
            }
            bridgeSession = session
            if (!VpnServiceState.transition(config.generation, VpnServiceState.RUNNING)) {
                stopBridge()
                return
            }
            getSystemService(NotificationManager::class.java).notify(
                NOTIFICATION_ID,
                notification("VPN routing policy is active"),
            )
            ConnectionControl.refresh(this)
            monitor = Thread({ monitorBridge(config.generation, session) }, "rays-vpn-monitor").apply {
                isDaemon = true
                start()
            }
        } catch (failure: Throwable) {
            if (VpnServiceState.snapshot().first == VpnServiceState.STOPPING) {
                stopVpn(config.generation)
                return
            }
            ConnectionControl.preferences(this).edit().putBoolean("running", false).commit()
            var bridgeStopped = stopBridge()
            if (bridgeStopped) try { NativeBridge.stopClient() } catch (_: Throwable) { bridgeStopped = false }
            closeTunnel()
            VpnServiceState.transition(config.generation, VpnServiceState.FAILED, failure.message ?: "Connection startup failed")
            ConnectionControl.refresh(this)
            if (config.generation == VpnServiceState.generation && config.generation == activeGeneration) {
                if (bridgeStopped) {
                    stopForeground(true)
                    VpnServiceState.completeFailedTeardown(config.generation)
                    stopSelfResult(startId)
                } else {
                    getSystemService(NotificationManager::class.java).notify(
                        NOTIFICATION_ID,
                        notification("VPN bridge cleanup failed; retry stop"),
                    )
                }
            }
        }
    }

    private fun monitorBridge(generation: Long, session: Long) {
        while (!Thread.currentThread().isInterrupted && generation == VpnServiceState.generation) {
            try {
                Thread.sleep(if (session > 0) 500 else 2000)
            } catch (_: InterruptedException) {
                return
            }
            val status = try {
                if (!NativeBridge.clientRunning()) 0 else if (session > 0) NativeBridge.status(session) else BRIDGE_RUNNING
            } catch (failure: Throwable) {
                VpnServiceState.transition(generation, VpnServiceState.FAILED, failure.message ?: "Could not read VPN bridge status")
                worker.execute { stopVpn(generation) }
                return
            }
            if (status != BRIDGE_RUNNING) {
                VpnServiceState.transition(generation, VpnServiceState.FAILED, "VPN packet bridge stopped unexpectedly")
                worker.execute { stopVpn(generation) }
                return
            }
        }
    }

    private fun stopVpn(generation: Long, stopStartId: Int = activeStartId) {
        if (generation != 0L && (generation != activeGeneration || generation != VpnServiceState.generation)) return
        val stoppingGeneration = activeGeneration
        val stoppingStartId = stopStartId
        val preserveFailure = VpnServiceState.snapshot().first == VpnServiceState.FAILED
        if (preserveFailure) ConnectionControl.preferences(this).edit().putBoolean("running", false).commit()
        if (!preserveFailure) VpnServiceState.transition(stoppingGeneration, VpnServiceState.STOPPING)
        monitor?.interrupt()
        monitor = null
        var bridgeStopped = stopBridge()
        closeTunnel()
        if (bridgeStopped) {
            try { NativeBridge.stopClient() }
            catch (error: Throwable) {
                bridgeStopped = false
                VpnServiceState.transition(stoppingGeneration, VpnServiceState.FAILED, error.message ?: "Transport cleanup failed")
            }
        }
        if (bridgeStopped) {
            if (VpnServiceState.generation == stoppingGeneration && activeGeneration == stoppingGeneration) {
                stopForeground(true)
            }
        }
        if (bridgeStopped && !preserveFailure && VpnServiceState.generation == stoppingGeneration) {
            VpnServiceState.transition(stoppingGeneration, VpnServiceState.STOPPED)
        } else if (bridgeStopped && preserveFailure) {
            VpnServiceState.completeFailedTeardown(stoppingGeneration)
        } else if (!bridgeStopped) {
            val failure = VpnServiceState.snapshot().second ?: "VPN bridge cleanup failed"
            VpnServiceState.transition(stoppingGeneration, VpnServiceState.FAILED, failure)
            if (VpnServiceState.generation == stoppingGeneration && activeGeneration == stoppingGeneration) {
                getSystemService(NotificationManager::class.java).notify(
                    NOTIFICATION_ID,
                    notification("$failure; retry stop"),
                )
            }
        }
        ConnectionControl.refresh(this)
        if (bridgeStopped && stoppingStartId > 0 && VpnServiceState.generation == stoppingGeneration) {
            stopSelfResult(stoppingStartId)
        }
    }

    private fun stopBridge(): Boolean {
        val session = bridgeSession
        if (session <= 0L) return true
        return try {
            if (NativeBridge.stop(session)) {
                bridgeSession = 0L
                true
            } else {
                false
            }
        } catch (failure: Throwable) {
            VpnServiceState.transition(activeGeneration, VpnServiceState.FAILED, failure.message ?: "VPN bridge cleanup failed")
            false
        }
    }

    private fun closeTunnel() {
        try {
            tunnel?.close()
        } catch (_: Exception) {
        } finally {
            tunnel = null
        }
    }

    override fun onRevoke() {
        ConnectionControl.preferences(this).edit().putBoolean("running", false).commit()
        val generation = activeGeneration
        VpnServiceState.transition(generation, VpnServiceState.STOPPING)
        worker.execute { stopVpn(generation) }
        super.onRevoke()
    }

    override fun onDestroy() {
        val generation = activeGeneration
        monitor?.interrupt()
        val state = VpnServiceState.snapshot().first
        if (generation == VpnServiceState.generation && (state == VpnServiceState.RUNNING || state == VpnServiceState.STARTING || VpnServiceState.cleanupPending())) {
            NativeBridge.cancelStart(generation)
            worker.execute { stopVpn(generation) }
        }
        worker.shutdown()
        super.onDestroy()
    }

    // The started foreground service owns the tunnel, independently of Activity tasks.
    override fun onTaskRemoved(rootIntent: Intent?) {
        ConnectionControl.refresh(this)
        super.onTaskRemoved(rootIntent)
    }

    override fun onBind(intent: Intent?) = super.onBind(intent)

    private fun notification(message: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Rays VPN", NotificationManager.IMPORTANCE_LOW),
            )
        }
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pending = launchIntent?.let {
            PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val stopIntent = Intent(this, RaysVpnService::class.java).apply {
            action = ACTION_STOP
            putExtra(EXTRA_GENERATION, activeGeneration)
        }
        val stop = PendingIntent.getService(this, 8702, stopIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.rays_notification)
            .setContentTitle(if (activeMode == "socks") "Rays SOCKS" else "Rays VPN")
            .setContentText(message)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(pending)
            .addAction(R.drawable.rays_notification, "Disconnect", stop)
            .build()
    }

    companion object {
        const val ACTION_START = "com.rays.connect.vpn.START"
        const val ACTION_STOP = "com.rays.connect.vpn.STOP"
        const val EXTRA_GENERATION = "generation"
        const val EXTRA_SOCKS = "socksAddr"
        const val EXTRA_DNS = "dnsResolver"
        const val EXTRA_IPV6 = "ipv6Enabled"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_APP_POLICY = "applicationPolicy"
        const val EXTRA_APPLICATIONS = "applications"
        const val BRIDGE_RUNNING = 1
        const val DNS_SINK = "10.0.0.2"
        private const val CHANNEL_ID = "rays-vpn"
        private const val NOTIFICATION_ID = 8701
    }
}
