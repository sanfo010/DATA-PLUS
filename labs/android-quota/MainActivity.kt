package com.dataplus.dataplus_mobile

import android.app.Activity
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

// Only compiled into the throwaway Wi-Fi lab application.
class MainActivity : FlutterActivity() {
    private var scanning: MethodChannel.Result? = null
    private var waiting: MethodChannel.Result? = null

    private fun vpnPresent(): Boolean {
        val manager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        return manager.allNetworks.any {
            manager.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }

    override fun configureFlutterEngine(engine: FlutterEngine) {
        super.configureFlutterEngine(engine)
        MethodChannel(engine.dartExecutor.binaryMessenger, "dataplus/usb").setMethodCallHandler { call, result ->
            when (call.method) {
                "wifi" -> {
                    val manager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                    val network = manager.activeNetwork
                    val caps = manager.getNetworkCapabilities(network)
                    val usb = registerReceiver(null, android.content.IntentFilter("android.hardware.usb.action.USB_STATE"))
                    val wired = usb?.getBooleanExtra("connected", false) == true
                    result.success(!wired && caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true && !vpnPresent())
                }
                "scan" -> {
                    if (scanning != null || waiting != null || vpnPresent()) {
                        result.success(null)
                    } else {
                        val request = android.content.Intent(this, com.journeyapps.barcodescanner.CaptureActivity::class.java)
                        request.action = "com.google.zxing.client.android.SCAN"
                        request.putExtra("SCAN_FORMATS", "QR_CODE")
                        request.putExtra("PROMPT_MESSAGE", "Cadre le QR DataPlus affiché sur ton PC")
                        request.putExtra("BEEP_ENABLED", false)
                        request.putExtra("BARCODE_IMAGE_ENABLED", false)
                        request.putExtra("SCAN_ORIENTATION_LOCKED", false)
                        scanning = result
                        try {
                            startActivityForResult(request, 8793)
                        } catch (_: Exception) {
                            scanning = null
                            result.success(null)
                        }
                    }
                }
                "local" -> {
                    val ip = call.arguments as? String
                    val manager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                    val network = manager.activeNetwork
                    val props = if (network != null) manager.getLinkProperties(network) else null
                    val target = ip?.split(".")?.mapNotNull { it.toIntOrNull() }
                    val same = target != null && target.size == 4 && target.all { it in 0..255 } &&
                        props?.linkAddresses?.any { link ->
                            val bytes = link.address.address
                            if (bytes.size != 4 || link.prefixLength !in 8..30) false else {
                                val mask = -1 shl (32 - link.prefixLength)
                                val own = bytes.fold(0) { acc, byte -> (acc shl 8) or (byte.toInt() and 255) }
                                val pc = target.fold(0) { acc, octet -> (acc shl 8) or octet }
                                own != pc && (own and mask) == (pc and mask) &&
                                    (pc and mask.inv()) != 0 && (pc and mask.inv()) != mask.inv()
                            }
                        } == true
                    result.success(same)
                }
                "active" -> result.success(vpnPresent())
                "prepare" -> {
                    if (waiting != null || vpnPresent()) {
                        result.success(false)
                    } else {
                        val dialog = VpnService.prepare(this)
                        if (dialog == null) result.success(true)
                        else {
                            waiting = result
                            startActivityForResult(dialog, 8792)
                        }
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        if (requestCode == 8793) {
            val pending = scanning
            scanning = null
            val raw = if (resultCode == Activity.RESULT_OK) data?.getStringExtra("SCAN_RESULT") else null
            pending?.success(raw?.takeIf { it.length <= 136 && it.startsWith("DP4~") })
            return
        }
        if (requestCode != 8792) {
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        waiting?.success(resultCode == Activity.RESULT_OK && VpnService.prepare(this) == null && !vpnPresent())
        waiting = null
    }
}
