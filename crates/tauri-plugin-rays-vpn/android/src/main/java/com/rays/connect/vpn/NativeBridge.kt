package com.rays.connect.vpn

internal object NativeBridge {
    init {
        System.loadLibrary("rays_connect_lib")
    }

    external fun start(fd: Int, socksAddr: String, dnsResolver: String, ipv6Enabled: Boolean, mtu: Int): Long
    external fun startClient(dataDir: String, generation: Long): String
    external fun cancelStart(generation: Long)
    external fun stopClient()
    external fun clientStatus(): String
    external fun clientRunning(): Boolean
    external fun status(session: Long): Int
    external fun stop(session: Long): Boolean
}
