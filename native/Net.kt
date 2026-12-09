package com.aegis.aegis_shield

import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import rikka.shizuku.Shizuku

class AegisApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Store.init(this)
        Net.register(this)
        try {
            Shizuku.addBinderReceivedListenerSticky { Ev.push() }
            Shizuku.addBinderDeadListener { Ev.push() }
            Shizuku.addRequestPermissionResultListener { _, _ -> Ev.push() }
        } catch (e: Throwable) {}
    }
}

class NetReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) { Net.refresh(c) }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) { Net.register(c); Net.refresh(c) }
}

object Net {
    private fun cm(c: Context): ConnectivityManager = c.getSystemService(ConnectivityManager::class.java)

    // Registered with a PendingIntent so network changes are delivered even when the process was killed.
    fun register(c: Context) {
        try {
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val fl = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            val pi = PendingIntent.getBroadcast(c, 1, Intent(c, NetReceiver::class.java).setAction("aegis.NET"), fl)
            try { cm(c).unregisterNetworkCallback(pi) } catch (e: Exception) {}
            cm(c).registerNetworkCallback(req, pi)
        } catch (e: Exception) {
            Db.add("error", "net_register")
        }
    }

    fun vpnPresent(c: Context): Boolean {
        val m = cm(c)
        return m.allNetworks.any { m.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
    }

    fun underlying(c: Context): String {
        val m = cm(c)
        var wifi = false
        var mob = false
        for (n in m.allNetworks) {
            val k = m.getNetworkCapabilities(n) ?: continue
            if (k.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !k.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (k.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) wifi = true
            else if (k.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) mob = true
        }
        return if (wifi) "wifi" else if (mob) "mobile" else "none"
    }

    fun dnsInfo(c: Context): Pair<List<String>, Boolean> {
        val m = cm(c)
        var target = m.activeNetwork
        for (n in m.allNetworks) {
            if (m.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) target = n
        }
        val lp = target?.let { m.getLinkProperties(it) } ?: return Pair(emptyList(), false)
        val priv = if (Build.VERSION.SDK_INT >= 28) lp.isPrivateDnsActive else false
        return Pair(lp.dnsServers.mapNotNull { it.hostAddress }, priv)
    }

    fun status(c: Context): String = when {
        Engine.internalActive() -> "internal"
        vpnPresent(c) -> "external"
        Store.bool("dropped", false) -> "dropped"
        else -> "none"
    }

    fun refresh(c: Context) {
        val internal = Engine.internalActive()
        val ext = vpnPresent(c) && !internal
        val seen = Store.bool("ext_seen", false)
        if (ext) {
            Store.put("ext_seen", true)
            Store.put("dropped", false)
        } else if (internal) {
            Store.put("ext_seen", false)
            Store.put("dropped", false)
        } else if (seen) {
            Store.put("ext_seen", false)
            Store.put("dropped", true)
            Db.add("alert", "external_vpn_lost")
            alert(c)
        }
        FirewallService.onNet(c)
        Ev.push()
    }

    private fun alert(c: Context) {
        try {
            val nm = c.getSystemService(NotificationManager::class.java)
            if (!nm.areNotificationsEnabled()) return
            nm.createNotificationChannel(NotificationChannel("alerts", "Alerts", NotificationManager.IMPORTANCE_HIGH))
            val ar = Store.str("lang", "") == "ar"
            val i = c.packageManager.getLaunchIntentForPackage(c.packageName)
            val pi = i?.let { PendingIntent.getActivity(c, 2, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT) }
            val n = Notification.Builder(c, "alerts")
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("AEGIS SHIELD")
                .setContentText(if (ar) "انقطع اتصال VPN — قد يكون اتصالك غير محمي" else "VPN connection lost — traffic may be unprotected")
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build()
            nm.notify(1001, n)
        } catch (e: Exception) {}
    }
}
