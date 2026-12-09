package com.aegis.aegis_shield

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private var pending: MethodChannel.Result? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED
        ) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 5)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val bm = flutterEngine.dartExecutor.binaryMessenger
        MethodChannel(bm, "aegis/engine").setMethodCallHandler { call, res -> handle(call, res) }
        EventChannel(bm, "aegis/events").setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(args: Any?, sink: EventChannel.EventSink) { Ev.sink = sink; Ev.start() }
            override fun onCancel(args: Any?) { Ev.stop() }
        })
    }

    private fun <T> bg(res: MethodChannel.Result, f: () -> T) {
        Thread {
            val r = try { f() } catch (e: Exception) { null }
            runOnUiThread { res.success(r) }
        }.start()
    }

    private fun handle(call: MethodCall, res: MethodChannel.Result) {
        when (call.method) {
            "state" -> res.success(Engine.snapshot())
            "prepare" -> {
                val i = VpnService.prepare(this)
                if (i == null) res.success(true) else { pending = res; startActivityForResult(i, 77) }
            }
            "start" -> res.success(Engine.start(this, call.argument<String>("mode") ?: "firewall"))
            "stop" -> { Engine.stop(this); res.success(true) }
            "apps" -> bg(res) { Apps.list(this) }
            "setRule" -> {
                val p = call.argument<String>("pkg") ?: ""
                val m = call.argument<Boolean>("mobile") ?: false
                val a = call.argument<Boolean>("allowed") ?: true
                if (p.isNotEmpty()) Store.put((if (m) "m:" else "w:") + p, a)
                FirewallService.reload()
                res.success(true)
            }
            "settings" -> res.success(Prefs.get())
            "setSettings" -> { (call.arguments as? Map<*, *>)?.let { Prefs.set(it) }; res.success(true) }
            "logs" -> res.success(Db.list())
            "clearLogs" -> { Db.clear(); res.success(true) }
            "importWg" -> res.success(Wg.import(call.argument<String>("text") ?: ""))
            "leak" -> bg(res) { Leak.run(this) }
            "shizukuRequest" -> { Shz.request(); res.success(true) }
            "updateList" -> bg(res) { Blocklist.update() }
            "vpnSettings" -> { startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS)); res.success(true) }
            "ackDrop" -> { Store.put("dropped", false); Ev.push(); res.success(true) }
            else -> res.notImplemented()
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 77) { pending?.success(resultCode == Activity.RESULT_OK); pending = null }
    }
}
