package xyz.jnsystems.commander

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.Context
import android.net.Uri
import android.widget.Toast

object NativeHandoff {
    private fun notice(a: Activity, message: String) = Toast.makeText(a,message,Toast.LENGTH_LONG).show()
    private fun copy(a: Activity, label: String, value: String) {
        (a.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText(label,value))
    }
    private fun app(a: Activity, pkg: String): Boolean = try {
        val i = a.packageManager.getLaunchIntentForPackage(pkg)
        if (i == null) false else { a.startActivity(i); true }
    } catch (_: Exception) { false }
    private fun uri(a: Activity, scheme: String, endpoint: String): Boolean = try {
        val i=Intent(Intent.ACTION_VIEW,Uri.parse("$scheme://$endpoint"))
        if (i.resolveActivity(a.packageManager)==null) false else {
            a.startActivity(Intent.createChooser(i,"Choose ${scheme.uppercase()} client")); true
        }
    } catch (_: Exception) { false }
    fun launch(a: Activity, service: String, address: String, port: Int, stillCurrent: () -> Boolean) {
        if (!stillCurrent()) { notice(a,"Network or selection changed. Tap Connect again."); return }
        require(service in RoutePolicy.services)
        val endpoint=RoutePolicy.endpoint(address,port)
        if (service=="ssh") {
            AlertDialog.Builder(a).setTitle("SSH · $endpoint")
                .setItems(arrayOf("Open SSH URI handler","Open Termux (copy command)")) { _, index ->
                    if (!stillCurrent()) { notice(a,"Network or selection changed. Tap Connect again."); return@setItems }
                    if (index==0) {
                        if (!uri(a,"ssh",endpoint)) notice(a,"No SSH URI handler. Use Termux instead.")
                    } else {
                        copy(a,"SSH connection","ssh -p $port $address")
                        if (app(a,"com.termux")) notice(a,"SSH command copied. Paste in Termux.")
                        else notice(a,"SSH command copied. Install Termux and OpenSSH if needed.")
                    }
                }.show()
            return
        }
        if (service in listOf("vnc","rdp") && uri(a,service,endpoint)) return
        copy(a,"Direct endpoint",endpoint)
        val packages=when(service) {
            "ru" -> listOf("com.remoteutilities.mviewer")
            "vnc" -> listOf("com.iiordanov.freebVNC","com.iiordanov.bVNC")
            else -> listOf("com.microsoft.rdc.androidx","com.iiordanov.freeaRDP")
        }
        if (packages.any { app(a,it) }) notice(a,"Direct endpoint copied. Paste in the viewer's direct connection setup.")
        else notice(a,"Matching local viewer not installed. Direct endpoint copied.")
    }
}
