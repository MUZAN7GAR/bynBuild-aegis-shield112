package com.aegis.aegis_shield

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.plugin.common.EventChannel
import rikka.shizuku.Shizuku
import java.io.File
import java.net.Inet6Address
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

object Store {
    lateinit var app: Context
    private lateinit var sp: SharedPreferences
    fun init(c: Context) {
        app = c.applicationContext
        sp = app.getSharedPreferences("aegis", Context.MODE_PRIVATE)
    }
    fun str(k: String, d: String): String = sp.getString(k, d) ?: d
    fun bool(k: String, d: Boolean): Boolean = sp.getBoolean(k, d)
    fun int(k: String, d: Int): Int = sp.getInt(k, d)
    fun has(k: String): Boolean = sp.contains(k)
    fun put(k: String, v: Any?) {
        val e = sp.edit()
        when (v) {
            null -> e.remove(k)
            is String -> e.putString(k, v)
            is Boolean -> e.putBoolean(k, v)
            is Int -> e.putInt(k, v)
            else -> {}
        }
        e.apply()
    }
    // true = internet allowed for this app on this network type
    fun allowed(pkg: String, mobile: Boolean): Boolean {
        val k = (if (mobile) "m:" else "w:") + pkg
        return if (sp.contains(k)) sp.getBoolean(k, true) else str("policy", "block") != "allow"
    }
}

class Db(c: Context) : SQLiteOpenHelper(c, "aegis.db", null, 1) {
    override fun onCreate(d: SQLiteDatabase) {
        d.execSQL("CREATE TABLE logs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT, msg TEXT)")
    }
    override fun onUpgrade(d: SQLiteDatabase, o: Int, n: Int) {}
    companion object {
        private var inst: Db? = null
        @Synchronized private fun get(): Db = inst ?: Db(Store.app).also { inst = it }
        fun add(kind: String, msg: String) {
            if (!Store.bool("log", true)) return
            try {
                val d = get().writableDatabase
                d.execSQL("INSERT INTO logs(ts,kind,msg) VALUES(?,?,?)", arrayOf<Any>(System.currentTimeMillis(), kind, msg))
                d.execSQL("DELETE FROM logs WHERE id < (SELECT MAX(id) - 500 FROM logs)")
            } catch (e: Exception) {}
        }
        fun list(): List<Map<String, Any>> {
            val out = ArrayList<Map<String, Any>>()
            try {
                get().readableDatabase.rawQuery("SELECT ts,kind,msg FROM logs ORDER BY id DESC LIMIT 300", null).use { c ->
                    while (c.moveToNext()) out.add(mapOf("ts" to c.getLong(0), "kind" to c.getString(1), "msg" to c.getString(2)))
                }
            } catch (e: Exception) {}
            return out
        }
        fun clear() { try { get().writableDatabase.execSQL("DELETE FROM logs") } catch (e: Exception) {} }
    }
}

object Crypto {
    private const val ALIAS = "aegis_wg_key"
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        return g.generateKey()
    }
    fun enc(s: String): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val ct = c.doFinal(s.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(c.iv + ct, Base64.NO_WRAP)
    }
    fun dec(s: String): String {
        val b = Base64.decode(s, Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        return String(c.doFinal(b, 12, b.size - 12), Charsets.UTF_8)
    }
}

object Prefs {
    private val strKeys = setOf("mode", "lang", "policy", "up", "dohUrl", "dotHost", "listUrl", "blockCustom", "allowCustom")
    private val boolKeys = setOf("kill", "log")
    fun get(): Map<String, Any?> = mapOf(
        "mode" to Store.str("mode", "firewall"),
        "lang" to Store.str("lang", ""),
        "policy" to Store.str("policy", "block"),
        "up" to Store.str("up", "doh"),
        "dohUrl" to Store.str("dohUrl", "https://cloudflare-dns.com/dns-query"),
        "dotHost" to Store.str("dotHost", "one.one.one.one"),
        "listUrl" to Store.str("listUrl", Blocklist.DEFAULT_URL),
        "blockCustom" to Store.str("blockCustom", ""),
        "allowCustom" to Store.str("allowCustom", ""),
        "kill" to Store.bool("kill", false),
        "log" to Store.bool("log", true),
        "listSha" to Store.str("listSha", ""),
        "listDate" to Store.str("listDate", ""),
        "listCount" to Store.int("listCount", 0)
    )
    fun set(m: Map<*, *>) {
        var reload = false
        for ((k, v) in m) {
            val key = k as? String ?: continue
            if (key in boolKeys && v is Boolean) Store.put(key, v)
            else if (key in strKeys && v is String && valid(key, v)) {
                if (key == "mode" && Engine.running()) continue
                Store.put(key, v)
                if (key == "policy") reload = true
            }
        }
        Blocklist.refreshCustom()
        if (reload) FirewallService.reload()
    }
    private fun valid(k: String, v: String): Boolean = when (k) {
        "dohUrl", "listUrl" -> v.startsWith("https://") && v.length < 300
        "dotHost" -> Regex("^[A-Za-z0-9.-]{1,253}$").matches(v)
        "policy" -> v == "block" || v == "allow"
        "up" -> v == "doh" || v == "dot"
        "mode" -> v == "firewall" || v == "dns" || v == "wg"
        else -> v.length < 20000
    }
}

object Ev {
    @Volatile var sink: EventChannel.EventSink? = null
    private val h = Handler(Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() { push(); h.postDelayed(this, 1000) }
    }
    fun start() { h.removeCallbacks(tick); h.post(tick) }
    fun stop() { sink = null; h.removeCallbacks(tick) }
    fun push() { h.post { try { sink?.success(Engine.snapshot()) } catch (e: Exception) {} } }
}

object Engine {
    fun internalActive(): Boolean = FirewallService.active || Wg.up
    fun running(): Boolean = internalActive()
    fun curMode(): String = if (FirewallService.active) FirewallService.cur else if (Wg.up) "wg" else ""
    fun snapshot(): Map<String, Any?> {
        val c = Store.app
        val d = Net.dnsInfo(c)
        return mapOf(
            "vpn" to Net.status(c),
            "mode" to curMode(),
            "idle" to FirewallService.idle,
            "net" to Net.underlying(c),
            "dns" to d.first,
            "privateDns" to d.second,
            "shizuku" to Shz.info(),
            "blocked" to FirewallService.blocked.get(),
            "dnsBlocked" to FirewallService.dnsBlocked.get(),
            "dnsAllowed" to FirewallService.dnsAllowed.get(),
            "wgConfigured" to Store.str("wg", "").isNotEmpty(),
            "wgState" to Wg.state,
            "kill" to Store.bool("kill", false)
        )
    }
    fun start(c: Context, m: String): String {
        if (android.net.VpnService.prepare(c) != null) return "need_prepare"
        if (internalActive()) stop(c)
        Store.put("mode", m)
        if (m == "wg") return Wg.up(c) ?: "ok"
        c.startService(Intent(c, FirewallService::class.java).putExtra("mode", m))
        return "ok"
    }
    fun stop(c: Context) {
        Wg.down()
        FirewallService.inst?.let { it.halt(); it.stopSelf() }
        Db.add("engine", "stop")
        Ev.push()
    }
}

object Apps {
    fun pkgs(c: Context): List<String> {
        val i = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return c.packageManager.queryIntentActivities(i, 0).map { it.activityInfo.packageName }
            .distinct().filter { it != c.packageName }
    }
    fun list(c: Context): List<Map<String, Any>> {
        val pm = c.packageManager
        val out = ArrayList<Map<String, Any>>()
        for (p in pkgs(c)) {
            val label = try { pm.getApplicationLabel(pm.getApplicationInfo(p, 0)).toString() } catch (e: Exception) { p }
            out.add(mapOf("pkg" to p, "label" to label, "wifi" to Store.allowed(p, false), "mobile" to Store.allowed(p, true)))
        }
        return out.sortedBy { (it["label"] as String).lowercase() }
    }
}

object Shz {
    fun info(): Map<String, Any?> {
        return try {
            val alive = Shizuku.pingBinder()
            var perm = "none"
            var uid = -1
            if (alive) {
                if (Shizuku.isPreV11()) perm = "old"
                else if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) { perm = "granted"; uid = Shizuku.getUid() }
                else perm = if (Shizuku.shouldShowRequestPermissionRationale()) "denied" else "ask"
            }
            mapOf("alive" to alive, "perm" to perm, "uid" to uid)
        } catch (e: Throwable) {
            mapOf("alive" to false, "perm" to "none", "uid" to -1)
        }
    }
    fun request() {
        try { if (Shizuku.pingBinder() && !Shizuku.isPreV11()) Shizuku.requestPermission(100) } catch (e: Throwable) {}
    }
}

object Blocklist {
    const val DEFAULT_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    private val seed = listOf(
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com",
        "app-measurement.com", "adcolony.com", "ads.mopub.com", "scorecardresearch.com"
    )
    private val domainRe = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
    @Volatile private var set: HashSet<String> = HashSet()
    @Volatile private var cb: Set<String> = emptySet()
    @Volatile private var ca: Set<String> = emptySet()

    private fun custom(k: String): Set<String> =
        Store.str(k, "").lines().map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
    fun refreshCustom() { cb = custom("blockCustom"); ca = custom("allowCustom") }
    fun load() {
        val s = HashSet<String>(seed)
        val f = File(Store.app.filesDir, "blocklist.txt")
        if (f.exists()) f.forEachLine { s.add(it) }
        set = s
        refreshCustom()
    }
    fun unload() { set = HashSet() }
    fun isBlocked(name: String): Boolean {
        var d = name.lowercase().trimEnd('.')
        while (true) {
            if (d in ca) return false
            if (d in set || d in cb) return true
            val i = d.indexOf('.')
            if (i < 0) return false
            d = d.substring(i + 1)
        }
    }
    fun update(): Map<String, Any?> {
        val url = Store.str("listUrl", DEFAULT_URL)
        if (!url.startsWith("https://")) return mapOf("ok" to false, "err" to "https_only")
        return try {
            val c = URL(url).openConnection() as HttpsURLConnection
            c.connectTimeout = 10000
            c.readTimeout = 20000
            if (c.responseCode != 200) return mapOf("ok" to false, "err" to "http_" + c.responseCode)
            val data = c.inputStream.use { it.readBytes() }
            if (data.size > 15_000_000) return mapOf("ok" to false, "err" to "too_large")
            val out = HashSet<String>()
            var bad = 0
            String(data, Charsets.UTF_8).lineSequence().forEach { raw ->
                val l = raw.substringBefore('#').trim()
                if (l.isEmpty()) return@forEach
                val t = l.split(Regex("\\s+"))
                val d = (if (t.size >= 2 && (t[0] == "0.0.0.0" || t[0] == "127.0.0.1")) t[1] else if (t.size == 1) t[0] else "").lowercase()
                if (d == "localhost" || d == "local" || d.endsWith(".localdomain")) return@forEach
                if (domainRe.matches(d)) out.add(d) else bad++
            }
            if (out.size < 1000 || bad > out.size / 50) return mapOf("ok" to false, "err" to "bad_format")
            val f = File(Store.app.filesDir, "blocklist.txt")
            val tmp = File(Store.app.filesDir, "blocklist.tmp")
            tmp.writeText(out.joinToString("\n"))
            if (!tmp.renameTo(f)) { f.delete(); tmp.renameTo(f) }
            val sha = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
            Store.put("listSha", sha.substring(0, 16))
            Store.put("listDate", java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(java.util.Date()))
            Store.put("listCount", out.size)
            Db.add("list", "updated " + out.size)
            mapOf("ok" to true, "count" to out.size)
        } catch (e: Exception) {
            mapOf("ok" to false, "err" to "network")
        }
    }
}

object Leak {
    private fun get(u: String): String? = try {
        val c = URL(u).openConnection() as HttpsURLConnection
        c.connectTimeout = 5000
        c.readTimeout = 5000
        if (c.responseCode == 200) c.inputStream.bufferedReader().use { it.readText() }.trim().take(64) else null
    } catch (e: Exception) { null }

    fun run(ctx: Context): Map<String, Any?> {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val an = cm.activeNetwork
        val caps = an?.let { cm.getNetworkCapabilities(it) }
        val lp = an?.let { cm.getLinkProperties(it) }
        val viaVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val dns = lp?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList<String>()
        val under = HashSet<String>()
        for (n in cm.allNetworks) {
            val c = cm.getNetworkCapabilities(n) ?: continue
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            cm.getLinkProperties(n)?.dnsServers?.forEach { a -> a.hostAddress?.let { under.add(it) } }
        }
        val v6route = lp?.routes?.any { it.isDefaultRoute && it.gateway is Inet6Address } == true
        val ip4 = get("https://api.ipify.org")
        val ip6 = get("https://api6.ipify.org")
        val verdict = when {
            !viaVpn -> "unprotected"
            dns.isEmpty() || dns.any { it in under } -> "dns_risk"
            ip6 != null && !v6route -> "ipv6_risk"
            ip4 == null -> "unverified"
            else -> "no_indicators"
        }
        Db.add("leak", verdict)
        return mapOf("verdict" to verdict, "ip4" to ip4, "ip6" to ip6, "dns" to dns, "viaVpn" to viaVpn)
    }
}
