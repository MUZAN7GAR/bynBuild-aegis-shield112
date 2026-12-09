package com.aegis.aegis_shield

import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import java.io.ByteArrayInputStream

object Wg {
    @Volatile var up = false
    @Volatile var state = "down"
    @Volatile var userStop = false
    private var backend: GoBackend? = null

    private val tunnel = object : Tunnel {
        override fun getName(): String = "aegis"
        override fun onStateChange(newState: Tunnel.State) {
            up = newState == Tunnel.State.UP
            state = newState.name.lowercase()
            Db.add("wg", state)
            if (newState == Tunnel.State.DOWN && !userStop) onDropped()
            Net.refresh(Store.app)
        }
    }

    // Best-effort kill switch: if the tunnel drops and no other VPN took over, black-hole traffic.
    // Android Always-on VPN + Lockdown (system settings) is the strong, system-enforced version.
    private fun onDropped() {
        if (!Store.bool("kill", false)) return
        val c = Store.app
        try {
            if (VpnService.prepare(c) == null && !Net.vpnPresent(c)) {
                c.startService(Intent(c, FirewallService::class.java).putExtra("mode", "blockall"))
            }
        } catch (e: Exception) {
            Db.add("error", "killswitch_start_failed")
        }
    }

    fun import(text: String): Map<String, Any?> {
        return try {
            val cfg = Config.parse(ByteArrayInputStream(text.toByteArray(Charsets.UTF_8)))
            Store.put("wg", Crypto.enc(text))
            Db.add("wg", "config_imported")
            mapOf("ok" to true, "peers" to cfg.peers.size)
        } catch (e: Exception) {
            mapOf("ok" to false)
        }
    }

    fun up(c: Context): String? {
        val enc = Store.str("wg", "")
        if (enc.isEmpty()) return "no_config"
        val cfg = try {
            Config.parse(ByteArrayInputStream(Crypto.dec(enc).toByteArray(Charsets.UTF_8)))
        } catch (e: Exception) { return "bad_config" }
        val be = backend ?: GoBackend(c.applicationContext).also { backend = it }
        userStop = false
        state = "connecting"
        Thread {
            try {
                be.setState(tunnel, Tunnel.State.UP, cfg)
            } catch (e: Exception) {
                state = "error"
                Db.add("wg", "error:" + e.javaClass.simpleName)
                Net.refresh(Store.app)
            }
        }.start()
        return null
    }

    fun down() {
        val be = backend ?: return
        if (!up && state != "connecting") return
        userStop = true
        up = false
        Thread {
            try { be.setState(tunnel, Tunnel.State.DOWN, null) } catch (e: Exception) {}
            state = "down"
            Net.refresh(Store.app)
        }.start()
    }
}
