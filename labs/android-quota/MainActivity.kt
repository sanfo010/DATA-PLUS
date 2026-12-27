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
                "nonce" -> result.success(intent.getStringExtra("usb_ticket"))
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
        if (requestCode != 8792) {
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        waiting?.success(resultCode == Activity.RESULT_OK && VpnService.prepare(this) == null && !vpnPresent())
        waiting = null
    }
}
