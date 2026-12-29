package com.dataplus.dataplus_mobile

import android.app.Activity
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

// Only compiled into the throwaway mobile lab application.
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
                "mobile" -> {
                    val manager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                    val network = manager.activeNetwork
                    val caps = manager.getNetworkCapabilities(network)
                    val usb = registerReceiver(null, android.content.IntentFilter("android.hardware.usb.action.USB_STATE"))
                    val wired = usb?.getBooleanExtra("connected", false) == true
                    result.success(!wired && caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && !vpnPresent())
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
            pending?.success(raw?.takeIf { it.length <= 169 && it.startsWith("DP116N~") })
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
