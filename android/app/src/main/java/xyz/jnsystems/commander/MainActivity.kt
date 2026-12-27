package xyz.jnsystems.commander

import android.app.Activity
import android.os.Bundle
import android.widget.*
import android.text.InputType
import org.json.JSONObject
import java.net.URI
import javax.net.ssl.HttpsURLConnection

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val panel = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(32,48,32,32) }
        val scroll = ScrollView(this).apply { addView(panel) }
        fun field(h: String, initial: String = "") = EditText(this).apply { hint=h; setText(initial); setSingleLine(); panel.addView(this) }
        panel.addView(TextView(this).apply { text="Connection Commander"; textSize=24f })
        val server=field("Directory HTTPS URL","https://commander.jnsystems.xyz")
        val identity=field("Enrolled device identity")
        val token=field("Device token").apply { inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD }
        val store=CredentialStore(this)
        token.isSaveEnabled=false
        token.importantForAutofill=android.view.View.IMPORTANT_FOR_AUTOFILL_NO
        val remember=CheckBox(this).apply { text="Remember credentials on this device"; panel.addView(this) }
        val invitation=field("One-time invitation code").apply {
            inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSaveEnabled=false
            importantForAutofill=android.view.View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val enroll=Button(this).apply { text="Join directory" }; panel.addView(enroll)
        val peer=field("Remote device identity")
        val result=TextView(this).apply { text="Enter enrolled device details"; setTextIsSelectable(true) }
        val button=Button(this).apply { text="Discover remote device" }
        panel.addView(button); panel.addView(result)
        try {
            store.load()?.let { server.setText(it.origin); identity.setText(it.identity); token.setText(it.token); remember.isChecked=true }
        } catch(e: Exception) { result.text="Saved credentials unavailable; enter details again" }
        val forget=Button(this).apply { text="Forget saved credentials" }
        panel.addView(forget)
        forget.setOnClickListener {
            try { store.clear(); token.setText(""); remember.isChecked=false; result.text="Saved credentials removed" }
            catch(e: Exception) { result.text="Could not clear saved credentials" }
        }
        enroll.setOnClickListener {
            val origin=server.text.toString().trim().trimEnd('/')
            val code=invitation.text.toString().trim()
            if(!code.matches(Regex("[A-Za-z0-9_-]{43}"))) { result.text="Enter a valid invitation"; return@setOnClickListener }
            val confirm=android.app.AlertDialog.Builder(this).setTitle("Join directory?")
                .setMessage("Redeem the one-time invitation at "+origin+". Existing saved credentials are replaced only after enrollment succeeds.")
                .setNegativeButton("Cancel",null).setPositiveButton("Join") { _,_ ->
                    invitation.setText(""); enroll.isEnabled=false; button.isEnabled=false; forget.isEnabled=false
                    Thread {
                        var saved: CredentialStore.Credentials?=null
                        val output=try {
                            val u=URI(origin)
                            require(u.scheme=="https" && u.host!=null && u.userInfo==null && u.query==null && u.fragment==null && u.path.isNullOrEmpty())
                            val c=u.resolve("/v1/enroll").toURL().openConnection() as HttpsURLConnection
                            try {
                                c.instanceFollowRedirects=false; c.connectTimeout=8000; c.readTimeout=8000
                                c.requestMethod="POST"; c.doOutput=true; c.setRequestProperty("Content-Type","application/json")
                                c.outputStream.use { it.write(JSONObject().put("invitation",code).toString().toByteArray(Charsets.UTF_8)) }
                                require(c.responseCode==200)
                                val bytes=c.inputStream.use { input ->
                                    val out=java.io.ByteArrayOutputStream(); val buf=ByteArray(512)
                                    while(true) { val n=input.read(buf); if(n<0) break; require(out.size()+n<=1024); out.write(buf,0,n) }; out.toByteArray()
                                }
                                val obj=JSONObject(String(bytes,Charsets.UTF_8))
                                val id=obj.getString("identity"); val secret=obj.getString("token")
                                require(id.matches(Regex("[A-Za-z0-9_-]{1,128}")) && secret.matches(Regex("[A-Za-z0-9_-]{43}")))
                                val entry=CredentialStore.Credentials(origin,id,secret)
                                store.save(entry); saved=entry
                                "Enrolled. Credentials saved securely on this phone."
                            } finally { c.disconnect() }
                        } catch(e: Exception) { "Enrollment failed. Ask for a fresh invitation if consumed." }
                        runOnUiThread {
                            saved?.let { identity.setText(it.identity); token.setText(it.token); remember.isChecked=true }
                            result.text=output; enroll.isEnabled=true; button.isEnabled=true; forget.isEnabled=true
                        }
                    }.start()
                }.create()
            confirm.show()
        }
        button.setOnClickListener {
            val origin=server.text.toString().trim(); val id=identity.text.toString().trim()
            val secret=token.text.toString(); val target=peer.text.toString().trim()
            val persist=remember.isChecked
            button.isEnabled=false; forget.isEnabled=false; enroll.isEnabled=false
            Thread {
                val output=try {
                    val u=URI(origin)
                    require(u.scheme=="https" && u.host!=null && u.userInfo==null && u.query==null && u.fragment==null && (u.path.isNullOrEmpty() || u.path=="/"))
                    require(id.matches(Regex("[A-Za-z0-9._-]{1,128}")) && target.matches(Regex("[A-Za-z0-9._-]{1,128}")))
                    require(secret.isNotEmpty() && secret.none { it.isWhitespace() })
                    val c=URI(origin.trimEnd('/')+"/v1/lookup").toURL().openConnection() as HttpsURLConnection
                    try {
                        c.instanceFollowRedirects=false; c.connectTimeout=8000; c.readTimeout=8000
                        c.requestMethod="POST"; c.doOutput=true
                        c.setRequestProperty("Content-Type","application/json")
                        c.setRequestProperty("X-Device-ID",id); c.setRequestProperty("Authorization","Bearer "+secret)
                        c.outputStream.use { it.write(JSONObject().put("identity",target).toString().toByteArray(Charsets.UTF_8)) }
                        if(c.responseCode!=200) "Directory response: "+c.responseCode
                        else {
                            val bytes=c.inputStream.use { input ->
                                val out=java.io.ByteArrayOutputStream(); val buf=ByteArray(1024)
                                while(true) { val n=input.read(buf); if(n<0) break; require(out.size()+n<=16384); out.write(buf,0,n) }; out.toByteArray()
                            }
                            val response=JSONObject(String(bytes,Charsets.UTF_8)).toString(2)
                            if(persist) store.save(CredentialStore.Credentials(origin,id,secret)) else store.clear()
                            response
                        }
                    } finally { c.disconnect() }
                } catch(e: Exception) { "Discovery failed: "+e.javaClass.simpleName }
                runOnUiThread { result.text=output; button.isEnabled=true; forget.isEnabled=true; enroll.isEnabled=true }
            }.start()
        }
        setContentView(scroll)
        if(android.os.Build.VERSION.SDK_INT>=35) {
            panel.setOnApplyWindowInsetsListener { v, insets ->
                val bars=insets.getInsets(android.view.WindowInsets.Type.systemBars())
                v.setPadding(32+bars.left,48+bars.top,32+bars.right,32+bars.bottom)
                insets
            }
        }
    }
}
