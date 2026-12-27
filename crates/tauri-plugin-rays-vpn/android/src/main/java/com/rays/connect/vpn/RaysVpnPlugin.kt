package com.rays.connect.vpn

import android.app.Activity
import android.content.Intent
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.ByteArrayOutputStream
import org.json.JSONObject

@InvokeArg
internal class StartArgs {
    lateinit var socksAddr: String
    lateinit var dnsResolver: String
    var ipv6Enabled: Boolean = false
    var mtu: Int = 1500
    var applicationPolicy: String = "all"
    var applications: Array<String> = emptyArray()
}

@InvokeArg
internal class StopArgs {
    var generation: Long = 0
}

@InvokeArg
internal class AdminPasswordOriginArgs {
    lateinit var origin: String
}

@InvokeArg
internal class SaveAdminPasswordArgs {
    lateinit var origin: String
    lateinit var password: String
}

@InvokeArg
internal class ExportRoutingFileArgs {
    lateinit var contents: String
}

@TauriPlugin
class RaysVpnPlugin(private val activity: Activity) : Plugin(activity) {
    @Volatile private var pendingStart: StartArgs? = null
    private var pendingRoutingExportContents: String? = null
    private var pendingRoutingImport = false

    @Command
    fun start(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(StartArgs::class.java).also(::validate)
        } catch (error: Throwable) {
            invoke.reject(error.message ?: "Invalid VPN configuration")
            return
        }
        val currentState = statusObject().getString("state")
        if (currentState == VpnServiceState.STARTING || currentState == VpnServiceState.RUNNING || currentState == VpnServiceState.STOPPING) {
            invoke.reject("Stop the current VPN session before starting another")
            return
        }
        val permission = if (ConnectionControl.mode(activity) == "vpn") android.net.VpnService.prepare(activity) else null
        if (permission != null) {
            synchronized(this) {
                if (pendingStart != null) {
                    invoke.reject("A VPN permission request is already pending")
                    return
                }
                pendingStart = args
            }
            startActivityForResult(invoke, permission, "onVpnPermissionResult")
        } else {
            launchService(invoke, args)
        }
    }

    @ActivityCallback
    fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        val args = synchronized(this) {
            val saved = pendingStart
            pendingStart = null
            saved
        }
        if (args == null) {
            invoke.reject("VPN request expired")
            return
        }
        if (result.resultCode != Activity.RESULT_OK) {
            invoke.reject("Android VPN permission was denied")
            return
        }
        launchService(invoke, args)
    }

    @Command
    fun stop(invoke: Invoke) {
        val args = invoke.parseArgs(StopArgs::class.java)
        synchronized(this) { pendingStart = null }
        try {
            ConnectionControl.call(activity, "stop", android.os.Bundle().apply { putLong("generation", args.generation) })
            invoke.resolve(statusObject())
        } catch (error: Exception) { invoke.reject(error.message ?: "Could not stop connection") }
    }

    @Command
    fun addQuickSettingsTile(invoke: Invoke) {
        if (android.os.Build.VERSION.SDK_INT < 33) {
            invoke.resolveObject(false)
            return
        }
        activity.getSystemService(android.app.StatusBarManager::class.java).requestAddTileService(
            android.content.ComponentName(activity, RaysTileService::class.java),
            "Rays Connect", android.graphics.drawable.Icon.createWithResource(activity, R.drawable.rays_notification),
            activity.mainExecutor,
        ) { result -> invoke.resolveObject(result == android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED || result == android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) }
    }

    @Command
    fun status(invoke: Invoke) {
        invoke.resolve(statusObject())
    }

    @Command
    fun saveAdminPassword(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(SaveAdminPasswordArgs::class.java)
            AdminCredentialStore.save(activity.applicationContext, args.origin, args.password)
            invoke.resolve()
        } catch (_: Exception) {
            invoke.reject("Could not save credentials")
        }
    }

    @Command
    fun loadAdminPassword(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(AdminPasswordOriginArgs::class.java)
            val password = AdminCredentialStore.load(activity.applicationContext, args.origin)
            if (password == null) invoke.resolve() else invoke.resolveObject(password)
        } catch (_: Exception) {
            invoke.reject("Could not load credentials")
        }
    }

    @Command
    fun clearAdminPassword(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(AdminPasswordOriginArgs::class.java)
            AdminCredentialStore.clear(activity.applicationContext, args.origin)
            invoke.resolve()
        } catch (_: Exception) {
            invoke.reject("Could not clear credentials")
        }
    }

    @Command
    fun exportRoutingFile(invoke: Invoke) {
        val contents = try {
            invoke.parseArgs(ExportRoutingFileArgs::class.java).contents.also(::validateRoutingFile)
        } catch (_: Exception) {
            invoke.reject("Invalid routing file")
            return
        }
        synchronized(this) {
            if (pendingRoutingExportContents != null) {
                invoke.reject("Another routing file export is pending")
                return
            }
            pendingRoutingExportContents = contents
        }
        try {
            val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/json"
                putExtra(Intent.EXTRA_TITLE, "rays-routing.json")
            }
            startActivityForResult(invoke, intent, "onRoutingFileCreated")
        } catch (_: Exception) {
            synchronized(this) { pendingRoutingExportContents = null }
            invoke.reject("Could not export routing file")
        }
    }

    @ActivityCallback
    fun onRoutingFileCreated(invoke: Invoke, result: ActivityResult) {
        val contents = synchronized(this) {
            val saved = pendingRoutingExportContents
            pendingRoutingExportContents = null
            saved
        }
        if (contents == null) {
            invoke.reject("Routing export is no longer active")
            return
        }
        val uri = result.data?.data
        if (result.resultCode != Activity.RESULT_OK || uri == null) {
            invoke.resolveObject(false)
            return
        }
        try {
            val bytes = contents.toByteArray(Charsets.UTF_8)
            activity.contentResolver.openOutputStream(uri, "wt")?.use { output ->
                output.write(bytes)
                output.flush()
            } ?: throw IllegalStateException("Could not open selected document")
            invoke.resolveObject(true)
        } catch (_: Exception) {
            invoke.reject("Could not export routing file")
        }
    }

    @Command
    fun importRoutingFile(invoke: Invoke) {
        synchronized(this) {
            if (pendingRoutingImport) {
                invoke.reject("Another routing file import is pending")
                return
            }
            pendingRoutingImport = true
        }
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/json"
            }
            startActivityForResult(invoke, intent, "onRoutingFileOpened")
        } catch (_: Exception) {
            synchronized(this) { pendingRoutingImport = false }
            invoke.reject("Could not open routing file")
        }
    }

    @ActivityCallback
    fun onRoutingFileOpened(invoke: Invoke, result: ActivityResult) {
        val wasPending = synchronized(this) {
            val saved = pendingRoutingImport
            pendingRoutingImport = false
            saved
        }
        if (!wasPending) {
            invoke.reject("Routing import is no longer active")
            return
        }
        val uri = result.data?.data
        if (result.resultCode != Activity.RESULT_OK || uri == null) {
            invoke.resolve()
            return
        }
        try {
            val contents = activity.contentResolver.openInputStream(uri)?.use(::readBoundedRoutingFile)
                ?: throw IllegalStateException("Could not read selected document")
            validateRoutingFile(contents)
            invoke.resolveObject(contents)
        } catch (_: Exception) {
            invoke.reject("Could not import routing file")
        }
    }

    private fun readBoundedRoutingFile(input: java.io.InputStream): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (output.size() + count > MAX_ROUTING_FILE_BYTES) {
                throw IllegalArgumentException("Routing file is too large")
            }
            output.write(buffer, 0, count)
        }
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        return decoder.decode(java.nio.ByteBuffer.wrap(output.toByteArray())).toString()
    }

    private fun validateRoutingFile(contents: String) {
        if (contents.isEmpty() || contents.length > MAX_ROUTING_FILE_BYTES) {
            throw IllegalArgumentException("Invalid routing file")
        }
        val bytes = contents.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_ROUTING_FILE_BYTES) throw IllegalArgumentException("Invalid routing file")
        val root = JSONObject(contents)
        if (root.keys().asSequence().toSet() != setOf("bypass")) {
            throw IllegalArgumentException("Invalid routing file")
        }
        val rules = root.optJSONArray("bypass") ?: throw IllegalArgumentException("Invalid routing file")
        if (rules.length() > MAX_ROUTING_RULES) throw IllegalArgumentException("Invalid routing file")
    }

    private fun launchService(invoke: Invoke, args: StartArgs) {
        try {
            ConnectionControl.start(activity, args.dnsResolver)
            invoke.resolve(statusObject())
        } catch (error: Exception) { invoke.reject(error.message ?: "Could not start connection") }
    }

    private fun validate(args: StartArgs) {
        val policy = ApplicationRoutingPolicy.create(args.applicationPolicy, args.applications.toList(), activity.packageName)
        // Reject a missing package before requesting consent or opening a TUN.
        policy.applications.forEach { activity.packageManager.getApplicationInfo(it, 0) }
        require(args.socksAddr.matches(Regex("127\\.0\\.0\\.1:[1-9][0-9]{0,4}"))) {
            "SOCKS listener must be a loopback IPv4 socket"
        }
        val port = args.socksAddr.substringAfterLast(':').toIntOrNull()
        require(port != null && port in 1..65535) { "Invalid SOCKS port" }
        require(args.dnsResolver.matches(Regex("[0-9a-fA-F:.]+"))) { "DNS resolver must be an IP literal" }
        require(args.mtu in 576..9000 && (!args.ipv6Enabled || args.mtu >= 1280)) { "Invalid VPN MTU" }
    }

    private fun statusObject(): JSObject = JSObject(ConnectionControl.call(activity, "status").toString())

    companion object {
        private const val MAX_ROUTING_FILE_BYTES = 128 * 1024
        private const val MAX_ROUTING_RULES = 256
    }
}
