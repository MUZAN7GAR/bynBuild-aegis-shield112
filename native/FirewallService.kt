package com.aegis.aegis_shield

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object Upstream {
    fun query(q: ByteArray): ByteArray? =
        try { if (Store.str("up", "doh") == "dot") dot(q) else doh(q) } catch (e: Exception) { null }

    private fun doh(q: ByteArray): ByteArray? {
        val c = URL(Store.str("dohUrl", "https://cloudflare-dns.com/dns-query")).openConnection() as? HttpsURLConnection ?: return null
        c.requestMethod = "POST"
        c.doOutput = true
        c.connectTimeout = 4000
        c.readTimeout = 4000
        c.setRequestProperty("Content-Type", "application/dns-message")
        c.setRequestProperty("Accept", "application/dns-message")
        c.outputStream.use { it.write(q) }
        if (c.responseCode != 200) return null
        return c.inputStream.use { it.readBytes() }.takeIf { it.size >= 12 }
    }

    private fun dot(q: ByteArray): ByteArray? {
        val host = Store.str("dotHost", "one.one.one.one")
        val plain = Socket()
        plain.connect(InetSocketAddress(host, 853), 4000)
        val s = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(plain, host, 853, true) as SSLSocket
        try {
            s.soTimeout = 4000
            s.startHandshake()
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, s.session)) return null
            val o = DataOutputStream(s.outputStream)
            o.writeShort(q.size)
            o.write(q)
            o.flush()
            val i = DataInputStream(s.inputStream)
            val b = ByteArray(i.readUnsignedShort())
            i.readFully(b)
            return b.takeIf { it.size >= 12 }
        } finally {
            try { s.close() } catch (e: Exception) {}
        }
    }
}

class FirewallService : VpnService() {
    companion object {
        @Volatile var active = false
        @Volatile var idle = false
        @Volatile var cur = "firewall"
        @Volatile var inst: FirewallService? = null
        val blocked = AtomicLong()
        val dnsBlocked = AtomicLong()
        val dnsAllowed = AtomicLong()
        const val DNS4 = "10.111.222.2"
        const val DNS6 = "fd11:1111:1111::2"

        fun reload() { val s = inst ?: return; if (active) s.rebuild(s.mode) }
        fun onNet(c: Context) {
            val s = inst ?: return
            if (active && s.mode == "firewall" && Net.underlying(c) != s.lastNet) s.rebuild("firewall")
        }
    }

    @Volatile var mode = "firewall"
    @Volatile var lastNet = ""
    private var tun: ParcelFileDescriptor? = null
    @Volatile private var gen = 0
    private val pool by lazy { Executors.newFixedThreadPool(4) }

    override fun onStartCommand(i: Intent?, f: Int, s: Int): Int {
        inst = this
        val m = i?.getStringExtra("mode") ?: Store.str("mode", "firewall")
        if (m == "wg") { stopSelf(); return START_NOT_STICKY }
        if (m == "dns") Blocklist.load()
        rebuild(m)
        return START_STICKY
    }

    @Synchronized fun rebuild(m: String) {
        mode = m
        cur = m
        lastNet = Net.underlying(this)
        active = true
        val g = ++gen
        val old = tun
        val fd = try { build(m) } catch (e: Exception) { null }
        tun = fd
        idle = fd == null && m == "firewall"
        if (fd != null) Thread { loop(fd, m, g) }.start()
        else if (!idle) Db.add("error", "establish_failed")
        try { old?.close() } catch (e: Exception) {}
        Db.add("engine", m + (if (idle) ":idle" else ""))
        Ev.push()
    }

    @Synchronized fun halt() {
        gen++
        active = false
        idle = false
        try { tun?.close() } catch (e: Exception) {}
        tun = null
        Blocklist.unload()
    }

    override fun onRevoke() {
        halt()
        Db.add("engine", "revoked")
        Net.refresh(this)
        super.onRevoke()
    }

    override fun onDestroy() {
        halt()
        inst = null
        super.onDestroy()
    }

    private fun build(m: String): ParcelFileDescriptor? {
        val b = Builder().setSession("AEGIS SHIELD").setMtu(1500)
            .addAddress("10.111.222.1", 32).addAddress("fd11:1111:1111::1", 128)
        b.setBlocking(true)
        when (m) {
            "dns" -> {
                b.addDisallowedApplication(packageName)
                b.addDnsServer(DNS4)
                b.addDnsServer(DNS6)
                b.addRoute(DNS4, 32)
                b.addRoute(DNS6, 128)
            }
            "blockall" -> {
                b.addDisallowedApplication(packageName)
                b.addRoute("0.0.0.0", 0)
                b.addRoute("::", 0)
            }
            else -> {
                val mobile = lastNet == "mobile"
                val apps = Apps.pkgs(this)
                if (Store.str("policy", "block") == "allow") {
                    b.addDisallowedApplication(packageName)
                    for (p in apps) if (Store.allowed(p, mobile)) try { b.addDisallowedApplication(p) } catch (e: Exception) {}
                } else {
                    var n = 0
                    for (p in apps) if (!Store.allowed(p, mobile)) try { b.addAllowedApplication(p); n++ } catch (e: Exception) {}
                    if (n == 0) return null
                }
                b.addRoute("0.0.0.0", 0)
                b.addRoute("::", 0)
            }
        }
        return b.establish()
    }

    private fun loop(fd: ParcelFileDescriptor, m: String, g: Int) {
        val ins = FileInputStream(fd.fileDescriptor)
        val outs = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        try {
            while (g == gen) {
                val n = ins.read(buf)
                if (n < 0) break
                if (n == 0) continue
                if (m == "dns") dnsPacket(buf.copyOf(n), outs) else count(buf, n)
            }
        } catch (e: Exception) {
        }
    }

    // Counts dropped connection attempts (TCP SYN, UDP datagrams) in firewall / kill-switch modes.
    private fun count(b: ByteArray, n: Int) {
        val v = (b[0].toInt() shr 4) and 15
        if (v == 4) {
            val ihl = (b[0].toInt() and 15) * 4
            val p = b[9].toInt() and 255
            if (p == 6) { if (n > ihl + 13 && (b[ihl + 13].toInt() and 0x12) == 0x02) blocked.incrementAndGet() }
            else if (p == 17) blocked.incrementAndGet()
        } else if (v == 6) {
            val p = b[6].toInt() and 255
            if (p == 6) { if (n > 53 && (b[53].toInt() and 0x12) == 0x02) blocked.incrementAndGet() }
            else if (p == 17) blocked.incrementAndGet()
        }
    }

    private fun dnsPacket(p: ByteArray, out: FileOutputStream) {
        val v = (p[0].toInt() shr 4) and 15
        val ipLen: Int
        if (v == 4) { ipLen = (p[0].toInt() and 15) * 4; if ((p[9].toInt() and 255) != 17) return }
        else if (v == 6) { ipLen = 40; if ((p[6].toInt() and 255) != 17) return }
        else return
        if (p.size < ipLen + 8 + 12) return
        val dport = ((p[ipLen + 2].toInt() and 255) shl 8) or (p[ipLen + 3].toInt() and 255)
        if (dport != 53) return
        val ulen = ((p[ipLen + 4].toInt() and 255) shl 8) or (p[ipLen + 5].toInt() and 255)
        val end = minOf(p.size, ipLen + ulen)
        if (end <= ipLen + 8 + 12) return
        val q = p.copyOfRange(ipLen + 8, end)
        pool.execute { answer(p, ipLen, v == 6, q, out) }
    }

    private fun answer(p: ByteArray, ipLen: Int, v6: Boolean, q: ByteArray, out: FileOutputStream) {
        try {
            val name = qname(q) ?: return
            var resp: ByteArray
            if (Blocklist.isBlocked(name)) {
                dnsBlocked.incrementAndGet()
                Db.add("dns-block", name)
                resp = reply(q, 3)
            } else {
                val r = Upstream.query(q)
                if (r != null) { dnsAllowed.incrementAndGet(); resp = r } else resp = reply(q, 2) // fail closed: SERVFAIL, never plaintext fallback
            }
            if (resp.size > 1400) { resp = reply(q, 0); resp[2] = (resp[2].toInt() or 2).toByte() }
            val pkt = wrap(p, ipLen, v6, resp)
            synchronized(out) { out.write(pkt) }
        } catch (e: Exception) {
        }
    }

    private fun qname(q: ByteArray): String? {
        var pos = 12
        val sb = StringBuilder()
        while (pos < q.size) {
            val l = q[pos].toInt() and 255
            if (l == 0) return if (sb.isEmpty()) null else sb.toString()
            if (l and 0xC0 != 0 || pos + 1 + l > q.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(q, pos + 1, l, Charsets.ISO_8859_1))
            pos += l + 1
        }
        return null
    }

    private fun reply(q: ByteArray, rcode: Int): ByteArray {
        var p = 12
        while (p < q.size && q[p].toInt() != 0) p += (q[p].toInt() and 255) + 1
        val r = q.copyOf(minOf(p + 5, q.size))
        r[2] = ((q[2].toInt() and 1) or 0x80).toByte()
        r[3] = (0x80 or rcode).toByte()
        r[4] = 0; r[5] = 1
        for (i in 6..11) r[i] = 0
        return r
    }

    private fun sum16(a: ByteArray, off: Int, len: Int): Long {
        var s = 0L
        var i = off
        val e = off + len
        while (i + 1 < e) { s += ((a[i].toInt() and 255) shl 8) or (a[i + 1].toInt() and 255); i += 2 }
        if (i < e) s += (a[i].toInt() and 255) shl 8
        return s
    }

    private fun fold(x: Long): Int {
        var s = x
        while ((s shr 16) != 0L) s = (s and 0xFFFF) + (s shr 16)
        return (s.inv() and 0xFFFF).toInt()
    }

    private fun wrap(src: ByteArray, ipLen: Int, v6: Boolean, payload: ByteArray): ByteArray {
        val ul = 8 + payload.size
        if (!v6) {
            val r = ByteArray(20 + ul)
            r[0] = 0x45; r[2] = (r.size shr 8).toByte(); r[3] = r.size.toByte(); r[6] = 0x40; r[8] = 64; r[9] = 17
            System.arraycopy(src, 16, r, 12, 4)
            System.arraycopy(src, 12, r, 16, 4)
            val c = fold(sum16(r, 0, 20))
            r[10] = (c shr 8).toByte(); r[11] = c.toByte()
            r[20] = src[ipLen + 2]; r[21] = src[ipLen + 3]; r[22] = src[ipLen]; r[23] = src[ipLen + 1]
            r[24] = (ul shr 8).toByte(); r[25] = ul.toByte()
            System.arraycopy(payload, 0, r, 28, payload.size)
            return r
        }
        val r = ByteArray(40 + ul)
        r[0] = 0x60; r[4] = (ul shr 8).toByte(); r[5] = ul.toByte(); r[6] = 17; r[7] = 64
        System.arraycopy(src, 24, r, 8, 16)
        System.arraycopy(src, 8, r, 24, 16)
        r[40] = src[ipLen + 2]; r[41] = src[ipLen + 3]; r[42] = src[ipLen]; r[43] = src[ipLen + 1]
        r[44] = (ul shr 8).toByte(); r[45] = ul.toByte()
        System.arraycopy(payload, 0, r, 48, payload.size)
        var c = fold(sum16(r, 8, 32) + ul + 17 + sum16(r, 40, ul))
        if (c == 0) c = 0xFFFF
        r[46] = (c shr 8).toByte(); r[47] = c.toByte()
        return r
    }
}
