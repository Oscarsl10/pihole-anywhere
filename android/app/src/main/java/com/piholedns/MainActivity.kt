package com.piholedns

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.Toast
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var statusView: TextView
    private lateinit var toggle: Button

    private val refresh = object : Runnable {
        override fun run() {
            statusView.text = DnsVpnService.status
            toggle.text = if (DnsVpnService.running) "Disable" else "Enable"
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val prefs = DnsVpnService.prefs(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
        }
        fun text(s: String, size: Float = 15f, bold: Boolean = false) = TextView(this).apply {
            text = s; textSize = size
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setPadding(0, pad / 2, 0, pad / 2)
        }

        root.addView(text("Pi-hole DNS", 22f, true))
        statusView = text("", 16f)
        root.addView(statusView)

        toggle = Button(this).apply {
            setOnClickListener { if (DnsVpnService.running) stopVpn() else startVpn() }
        }
        root.addView(toggle, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))

        root.addView(Button(this).apply {
            text = "Search for Pi-hole now"
            setOnClickListener {
                if (DnsVpnService.running) {
                    DnsVpnService.status = "Searching for Pi-hole on the network..."
                    startService(Intent(this@MainActivity, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_RESCAN))
                    Toast.makeText(this@MainActivity, "Searching for Pi-hole...", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(this@MainActivity, "Tap ENABLE first", Toast.LENGTH_SHORT).show()
                }
            }
        }, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))

        root.addView(text("Pi-hole IP (optional; leave empty to discover it on the Wi-Fi network):", 14f))
        val manual = EditText(this).apply {
            hint = "e.g. 192.168.1.10"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setText(prefs.getString("manual_ip", ""))
        }
        root.addView(manual, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
        root.addView(Button(this).apply {
            text = "Save IP"
            setOnClickListener {
                prefs.edit().putString("manual_ip", manual.text.toString().trim()).apply()
                if (DnsVpnService.running) startService(Intent(this@MainActivity, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_RESCAN))
            }
        }, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))

        root.addView(text(
            "To start automatically when the device boots: Settings > Network > VPN > Pi-hole DNS > " +
                "turn on \"Always-on VPN\". Do not turn on \"Block connections without VPN\".\n\n" +
                "If \"Private DNS\" is set to a manual hostname, switch it to Automatic or Off, " +
                "otherwise Android ignores this app.", 13f))
        root.addView(Button(this).apply {
            text = "Open VPN settings"
            setOnClickListener { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
        }, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))

        // Draw edge-to-edge on every version (Android 15 enforces it) and
        // pad the content for the status and navigation bars.
        val scroll = ScrollView(this).apply { addView(root) }
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            val (top, bottom) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                i.top to i.bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetTop to insets.systemWindowInsetBottom
            }
            v.setPadding(0, top, 0, bottom)
            insets
        }
        scroll.setBackgroundColor(Color.rgb(250, 250, 250))
        setContentView(scroll)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            window.insetsController?.setSystemBarsAppearance(
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            )
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
            @Suppress("DEPRECATION")
            window.statusBarColor = Color.TRANSPARENT
        }

        // If it was enabled before, re-enable it when the app opens
        if (prefs.getBoolean("enabled", false) && !DnsVpnService.running) startVpn()
    }

    override fun onResume() { super.onResume(); handler.post(refresh) }
    override fun onPause() { handler.removeCallbacks(refresh); super.onPause() }

    private fun startVpn() {
        val consent = VpnService.prepare(this)
        if (consent != null) startActivityForResult(consent, REQ_VPN) else launch()
    }

    private fun launch() {
        startService(Intent(this, DnsVpnService::class.java))
    }

    private fun stopVpn() {
        DnsVpnService.prefs(this).edit().putBoolean("enabled", false).apply()
        startService(Intent(this, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
    }

    @Deprecated("Activity API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) launch()
    }

    companion object { private const val REQ_VPN = 1 }
}
