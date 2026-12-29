package xyz.jnsystems.commander

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.WindowInsets
import android.widget.*
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONObject
import java.net.URI
import javax.net.ssl.HttpsURLConnection

class MainActivity : Activity() {
    private lateinit var server: EditText
    private lateinit var identity: EditText
    private lateinit var token: EditText
    private lateinit var invitation: EditText
    private lateinit var remember: CheckBox
    private lateinit var result: TextView
    private lateinit var store: CredentialStore
    private lateinit var enroll: Button
    private lateinit var scan: Button
    private lateinit var forget: Button
    private lateinit var discover: Button
    private lateinit var peer: EditText
    private lateinit var connections: LinearLayout
    private var boundOrigin: String? = null
    private var busy = false

    private fun origin(value: String): String {
        val u = URI(value.trim())
        require(u.scheme.equals("https", true) && u.host != null && u.userInfo == null &&
                u.query == null && u.fragment == null && (u.path.isNullOrEmpty() || u.path == "/") &&
                (u.port == -1 || u.port in 1..65535))
        return URI("https", null, u.host.lowercase(java.util.Locale.ROOT),
            if (u.port == 443) -1 else u.port, null, null, null).toString()
    }
    private fun validIdentity(value: String) = value.matches(Regex("[A-Za-z0-9._-]{1,128}"))
    private fun validSecret(value: String) = value.isNotEmpty() && value.length <= 512 && value.none { it.isWhitespace() }
    private fun validInvite(value: String) = value.matches(Regex("[A-Za-z0-9_-]{43}"))

    private fun post(base: String, path: String, data: JSONObject, credentials: CredentialStore.Credentials? = null): Pair<Int, JSONObject?> {
        val c = URI(base + path).toURL().openConnection() as HttpsURLConnection
        try {
            c.instanceFollowRedirects = false
            c.connectTimeout = 8000; c.readTimeout = 8000
            c.requestMethod = "POST"; c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            credentials?.let {
                require(it.origin == base)
                c.setRequestProperty("X-Device-ID", it.identity)
                c.setRequestProperty("Authorization", "Bearer " + it.token)
            }
            c.outputStream.use { it.write(data.toString().toByteArray(Charsets.UTF_8)) }
            val status = c.responseCode
            if (status != 200) return status to null
            val bytes = c.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    require(out.size() + n <= 16384)
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
            return status to JSONObject(String(bytes, Charsets.UTF_8))
        } finally { c.disconnect() }
    }

    private fun controls() {
        server.isEnabled = !busy && boundOrigin == null
        identity.isEnabled = !busy && boundOrigin == null
        token.isEnabled = !busy && boundOrigin == null
        invitation.isEnabled = !busy && boundOrigin == null
        remember.isEnabled = !busy && boundOrigin == null
        enroll.isEnabled = !busy && boundOrigin == null
        scan.isEnabled = !busy && boundOrigin == null
        forget.isEnabled = !busy
        discover.isEnabled = !busy
        for (idx in 0 until connections.childCount) connections.getChildAt(idx).isEnabled = !busy
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val panel = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            addView(panel)
            setOnApplyWindowInsetsListener { _, insets ->
                @Suppress("DEPRECATION")
                panel.setPadding(32 + insets.systemWindowInsetLeft, 24 + insets.systemWindowInsetTop,
                    32 + insets.systemWindowInsetRight, 32 + insets.systemWindowInsetBottom)
                insets
            }
        }
        fun field(h: String) = EditText(this).apply { hint = h; setSingleLine(); panel.addView(this) }
        fun action(label: String) = Button(this).apply { text = label; panel.addView(this) }
        fun sensitive(f: EditText) {
            f.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            f.isSaveEnabled = false
            f.importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO
        }
        panel.addView(TextView(this).apply { text = "Connection Commander"; textSize = 24f })
        server = field("Directory HTTPS URL (e.g. https://directory.example.org)")
        scan = action("Scan enrollment QR")
        invitation = field("One-time invitation").also { sensitive(it) }
        remember = CheckBox(this).apply { text = "Remember credentials on this device"; isChecked = true; panel.addView(this) }
        enroll = action("Enroll this device")
        identity = field("Device identity (manual enrollment)")
        token = field("Device token (manual enrollment)").also { sensitive(it) }
        peer = field("Remote device identity")
        discover = action("Discover remote device")
        result = TextView(this).apply { text = "Scan an invitation or enter your directory details"; setTextIsSelectable(true); panel.addView(this) }
        connections = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; panel.addView(this) }
        forget = action("Forget credentials / change server")
        store = CredentialStore(this)
        try {
            store.load()?.let {
                val base = origin(it.origin)
                require(validIdentity(it.identity) && validSecret(it.token))
                server.setText(base); identity.setText(it.identity); token.setText(it.token)
                boundOrigin = base
                result.text = "Ready to discover a remote device"
            }
        } catch (_: Exception) { result.text = "Saved credentials unavailable; forget and enroll again" }
        controls()
        forget.setOnClickListener {
            try {
                store.clear(); boundOrigin = null; token.setText(""); identity.setText(""); invitation.setText(""); connections.removeAllViews()
                result.text = "Credentials removed. You can choose a server or enroll again."
                controls()
            } catch (_: Exception) { result.text = "Could not clear saved credentials" }
        }
        scan.setOnClickListener {
            IntentIntegrator(this).setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                .setPrompt("Scan a Connection Commander invitation").setBeepEnabled(false)
                .setOrientationLocked(false).initiateScan()
        }
        enroll.setOnClickListener {
            val base = try { origin(server.text.toString()) } catch (_: Exception) {
                result.text = "Enter a valid HTTPS directory URL"; return@setOnClickListener
            }
            val code = invitation.text.toString().trim()
            if (!validInvite(code)) { result.text = "Enter a valid one-time invitation"; return@setOnClickListener }
            val persist = remember.isChecked
            AlertDialog.Builder(this).setTitle("Enroll this device?")
                .setMessage("Send the invitation to " + base + "?")
                .setNegativeButton("Cancel", null).setPositiveButton("Enroll") { _, _ ->
                    busy = true; controls(); result.text = "Enrolling…"
                    Thread {
                        var issued: CredentialStore.Credentials? = null
                        val output = try {
                            val (status, response) = post(base, "/v1/enroll", JSONObject().put("invitation", code))
                            if (status != 200) {
                                if (status == 403) "Invitation expired, invalid or already used"
                                else "Enrollment response: " + status
                            } else {
                                val body = requireNotNull(response)
                                val id = body.getString("identity"); val secret = body.getString("token")
                                require(validIdentity(id) && validSecret(secret))
                                val credentials = CredentialStore.Credentials(base, id, secret)
                                issued = credentials
                                if (persist) store.save(credentials) else store.clear()
                                "Enrolled. Enter a remote device identity to discover it."
                            }
                        } catch (_: Exception) {
                            if (issued != null) "Enrolled but storage failed. Credentials are available for this session."
                            else "Enrollment failed. Check the server and invitation."
                        }
                        runOnUiThread {
                            issued?.let {
                                server.setText(it.origin); identity.setText(it.identity); token.setText(it.token)
                                invitation.setText(""); boundOrigin = it.origin
                            }
                            result.text = output; busy = false; controls()
                        }
                    }.start()
                }.show()
        }
        discover.setOnClickListener {
            val base = try { origin(server.text.toString()) } catch (_: Exception) {
                result.text = "Enter a valid HTTPS directory URL"; return@setOnClickListener
            }
            val id = identity.text.toString().trim(); val secret = token.text.toString()
            val target = peer.text.toString().trim(); val persist = remember.isChecked
            if (!validIdentity(id) || !validIdentity(target) || !validSecret(secret) ||
                (boundOrigin != null && boundOrigin != base)) {
                result.text = "Check device identity and credentials"; return@setOnClickListener
            }
            val creds = CredentialStore.Credentials(base, id, secret)
            connections.removeAllViews(); busy = true; controls(); result.text = "Discovering…"
            Thread {
                var authenticated = false
                var device: JSONObject? = null
                val output = try {
                    val (status, response) = post(base, "/v1/lookup", JSONObject().put("identity", target), creds)
                    authenticated = status == 200 || status == 404
                    if (authenticated && boundOrigin == null) {
                        if (persist) store.save(creds) else store.clear()
                    }
                    when (status) {
                        200 -> requireNotNull(response).also { device = it }.toString(2)
                        404 -> "Remote device not found or unavailable"
                        401 -> "Credentials rejected. Forget them and enroll again."
                        else -> "Directory response: " + status
                    }
                } catch (_: Exception) { "Discovery or credential storage failed" }
                runOnUiThread {
                    if (authenticated) boundOrigin = base
                    result.text = output; busy = false; controls()
                    if (!isFinishing && !isDestroyed) showConnections(device,target)
                }
            }.start()
        }
        setContentView(scroll)
    }


    private fun showConnections(record: JSONObject?, target: String) {
        connections.removeAllViews()
        if (record == null || record.optString("identity") != target || !record.optBoolean("online")) return
        val advertised = record.optJSONObject("services") ?: return
        for (service in RoutePolicy.services) {
            if (!advertised.has(service)) continue
            connections.addView(Button(this).apply {
                text = "Connect ${service.uppercase()} to $target"
                setOnClickListener { connectFresh(target,service) }
            })
        }
        controls()
    }

    private fun connectFresh(target: String, service: String) {
        if (busy || peer.text.toString().trim() != target) {
            result.text = "Discover the selected device again"; return
        }
        val base = try { origin(server.text.toString()) } catch (_: Exception) {
            result.text = "Invalid directory"; return
        }
        val id=identity.text.toString().trim()
        val key=token.text.toString()
        if (boundOrigin != base || !validIdentity(id) || !validSecret(key) || id == target) {
            result.text = "Valid enrolled viewer identity required"; return
        }
        val credentials=CredentialStore.Credentials(base,id,key)
        busy=true; controls(); result.text="Checking direct route…"
        Thread {
            val route=try {
                val (status,record)=post(base,"/v1/lookup",JSONObject().put("identity",target),credentials)
                require(status==200)
                DirectRoutes.resolve(this,requireNotNull(record),target,service)
            } catch (_: Exception) { null }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                busy=false; controls()
                if (route==null) result.text="No reachable direct service on the current physical network. If a VPN is active, disconnect it and retry. No relay attempted."
                else {
                    result.text="Direct service reachable. Native client handles authentication."
                    if (hasWindowFocus() && peer.text.toString().trim() == target && DirectRoutes.stillCurrent(this,route)) {
                        NativeHandoff.launch(this,service,route.address,route.port) {
                            DirectRoutes.stillCurrent(this,route) && peer.text.toString().trim() == target &&
                                boundOrigin == base && identity.text.toString().trim() == id && token.text.toString() == key
                        }
                    } else result.text="Network or selection changed. Tap Connect again."
                }
            }
        }.start()
    }

    @Deprecated("Required by the scanner activity")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val scanned = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (scanned == null) { super.onActivityResult(requestCode, resultCode, data); return }
        val raw = scanned.contents ?: return
        if (busy || boundOrigin != null) return
        try {
            require(raw.length <= 2048)
            val payload = JSONObject(raw)
            require(payload.getInt("version") == 1)
            val base = origin(payload.getString("server"))
            val code = payload.getString("invitation")
            require(validInvite(code))
            server.setText(base); invitation.setText(code)
            identity.setText(""); token.setText("")
            result.text = "Invitation scanned for " + base + ". Tap Enroll this device to confirm."
        } catch (_: Exception) { result.text = "Invalid Connection Commander QR invitation" }
    }
}
