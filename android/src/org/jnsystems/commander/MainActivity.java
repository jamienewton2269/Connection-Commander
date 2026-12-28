package org.jnsystems.commander;
import android.Manifest;import android.app.*;import android.content.*;import android.content.pm.PackageManager;import android.graphics.Color;import android.net.Uri;import android.os.*;import android.view.*;import android.widget.*;
import java.text.SimpleDateFormat;import java.util.*;import java.util.concurrent.*;import org.json.*;

public final class MainActivity extends Activity{
 private final Handler ui=new Handler(Looper.getMainLooper());
 private final ExecutorService worker=Executors.newSingleThreadExecutor();
 private Config config;private boolean visible,loading,current;private int generation;
 private List<JSONObject> hosts=new ArrayList<>();private LinearLayout root,rows;private TextView status,hostStatus;private Button hostButton;
 private static final int BLUE=0xff164a76,GRAY=0xff505c6a,GREEN=0xff187347,RED=0xffa13b3b;
 private int dp(float n){return (int)(getResources().getDisplayMetrics().density*n+0.5f);}
 private TextView text(String s,int size,int color){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);t.setPadding(0,dp(3),0,dp(3));return t;}
 private Button button(String label,View.OnClickListener listener){Button b=new Button(this);b.setText(label);b.setAllCaps(false);b.setOnClickListener(listener);return b;}
 private LinearLayout column(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);return l;}
 private LinearLayout row(){LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.HORIZONTAL);return l;}
 private void weight(LinearLayout l,Button b){l.addView(b,new LinearLayout.LayoutParams(0,-2,1));}
 @Override public void onCreate(Bundle saved){super.onCreate(saved);try{config=Config.load(this);}catch(Exception e){new AlertDialog.Builder(this).setMessage("Saved device identity cannot be opened. Clear app data and enroll again if recovery is not possible.").setPositiveButton("OK",null).show();}
  root=column();root.setPadding(dp(14),dp(12),dp(14),dp(8));root.setBackgroundColor(0xfff4f7fa);setContentView(root);
  if(Build.VERSION.SDK_INT>=35)root.setOnApplyWindowInsetsListener((v,i)->{android.graphics.Insets a=i.getInsets(WindowInsets.Type.systemBars());v.setPadding(dp(14)+a.left,dp(12)+a.top,dp(14)+a.right,dp(8)+a.bottom);return i;});
  TextView heading=text("Connection Commander",24,BLUE);heading.setTypeface(null,1);root.addView(heading);
  status=text("Set up your directory",14,GRAY);root.addView(status);
  LinearLayout actions=row();weight(actions,button("Refresh",v->refresh()));weight(actions,button("Setup / enroll",v->setup()));root.addView(actions);
  hostStatus=text(PresenceService.status,13,GRAY);root.addView(hostStatus);
  hostButton=button("Enable phone host mode",v->toggleHost());root.addView(hostButton);
  ScrollView scroll=new ScrollView(this);rows=column();scroll.addView(rows);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
  LinearLayout footer=row();weight(footer,button("Termux",v->openManual("com.termux","Install Termux to use its SSH client.")));weight(footer,button("TeamViewer",v->teamViewer()));root.addView(footer);
  root.addView(text("Direct routes only · third-party clients retain their own authentication",12,GRAY));
  redraw();
 }
 private final Runnable tick=new Runnable(){public void run(){if(!visible)return;hostStatus.setText(PresenceService.status);hostButton.setText(PresenceService.running?"Stop phone host mode":"Enable phone host mode");ui.postDelayed(this,1000);}};
 private final Runnable poll=new Runnable(){public void run(){if(visible){refresh();ui.postDelayed(this,30000);}}};
 @Override protected void onStart(){super.onStart();visible=true;ui.post(tick);ui.post(poll);}
 @Override protected void onStop(){visible=false;ui.removeCallbacks(tick);ui.removeCallbacks(poll);super.onStop();}
 @Override protected void onDestroy(){generation++;worker.shutdownNow();super.onDestroy();}
 private void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
 private void setup(){
  final AlertDialog[] setupDialog={null};
  LinearLayout form=column();form.setPadding(dp(20),0,dp(20),0);
  EditText origin=new EditText(this);origin.setSingleLine(true);origin.setHint("https://your-directory.example");if(config!=null)origin.setText(config.origin);form.addView(origin);
  form.addView(button("Use JNS preset",v->origin.setText("https://commander.jnsystems.xyz")));
  EditText name=new EditText(this);name.setSingleLine(true);name.setHint("Phone name");name.setText(config==null?Build.MODEL:config.name);form.addView(name);
  EditText ports=new EditText(this);ports.setHint("Optional host services: ssh:8022, vnc:5900");ports.setText(config==null?"":Config.formatServices(config.services));form.addView(ports);
  form.addView(button("Join with one-time invitation",v->{
   try{String o=Config.origin(origin.getText().toString());String n=name.getText().toString().trim();JSONObject p=Config.parseServices(ports.getText().toString());
    if(n.isEmpty()||n.length()>80||n.matches(".*[\\p{Cntrl}].*"))throw new IllegalArgumentException();
    if(config!=null){new AlertDialog.Builder(this).setTitle("Replace current enrollment?").setMessage("Existing registration is unchanged until you revoke it. The local identity will be replaced only after successful enrollment.").setNegativeButton("Cancel",null).setPositiveButton("Continue",(a,b)->{setupDialog[0].dismiss();join(o,n,p);}).show();}else{setupDialog[0].dismiss();join(o,n,p);}
   }catch(Exception e){toast("Check HTTPS origin, name and service ports.");}
  }));
  form.addView(text("Only configured services that are actually listening are reported. This app never starts a shell, screen server or VPN.",13,GRAY));
  AlertDialog d=new AlertDialog.Builder(this).setTitle("Device setup").setView(form).setPositiveButton("Save",null).setNeutralButton("Enrollment request",(x,y)->enrollment()).setNegativeButton("Cancel",null).create();
  setupDialog[0]=d;
  d.setOnShowListener(x->d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
   try{String o=Config.origin(origin.getText().toString());JSONObject p=Config.parseServices(ports.getText().toString());String n=name.getText().toString();
    if(config!=null&&!config.origin.equals(o)){
     new AlertDialog.Builder(this).setTitle("Change directory?").setMessage("A new device identity will be generated. The old server registration must be revoked separately.").setNegativeButton("Cancel",null).setPositiveButton("Change",(a,b)->{save(o,n,p,true);d.dismiss();}).show();
    }else{if(save(o,n,p,false))d.dismiss();}
   }catch(Exception e){toast("Check HTTPS origin, name and service ports.");}
  }));d.show();
 }
 private void join(String o,String name,JSONObject ports){
  EditText code=new EditText(this);code.setSingleLine(true);code.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);code.setHint("One-time invitation code");code.setSaveEnabled(false);
  AlertDialog d=new AlertDialog.Builder(this).setTitle("Join "+o).setMessage("Enter the code supplied by your directory administrator. It expires after five minutes.").setView(code).setNegativeButton("Cancel",null).setPositiveButton("Join",null).create();
  d.setOnShowListener(x->d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
   String value=code.getText().toString().trim();if(!value.matches("[A-Za-z0-9_-]{43}")){toast("Invalid invitation");return;}
   d.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);d.getButton(AlertDialog.BUTTON_NEGATIVE).setEnabled(false);d.setCancelable(false);code.setText("");
   worker.execute(()->{try{JSONObject result=Directory.redeem(o,value);Config joined=Config.saveEnrolled(this,o,name,ports,result);
    ui.post(()->{if(isDestroyed())return;stopService(new Intent(this,PresenceService.class));config=joined;generation++;loading=false;current=false;hosts.clear();redraw();d.dismiss();toast("Device enrolled");refresh();});
   }catch(Exception e){ui.post(()->{if(!isDestroyed()){d.dismiss();toast("Enrollment failed. Request a new invitation if the code was consumed.");}});}});
  }));d.show();
 }
 private boolean save(String o,String name,JSONObject ports,boolean replacement){
  try{stopService(new Intent(this,PresenceService.class));boolean fresh=config==null||replacement;config=Config.save(this,o,name,ports,replacement);generation++;loading=false;current=false;hosts.clear();redraw();if(fresh)enrollment();refresh();return true;}
  catch(Exception e){toast("Could not save protected local identity.");return false;}
 }
 private void copy(String label,String value){((ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText(label,value));}
 private void enrollment(){
  if(config==null){toast("Save the device setup first.");return;}
  try{String value=config.enrollment();TextView content=text("Send only this device ID and SHA-256 digest to the directory administrator. The private device token never leaves the phone except as its HTTPS authentication.\n\n"+value,14,GRAY);content.setTextIsSelectable(true);content.setPadding(dp(20),dp(8),dp(20),dp(8));
   new AlertDialog.Builder(this).setTitle("Enrollment request").setView(content).setPositiveButton("Copy request",(a,b)->copy("Directory enrollment",value)).setNegativeButton("Close",null).show();
  }catch(Exception e){toast("Enrollment unavailable");}
 }
 private void toggleHost(){
  if(PresenceService.running){stopService(new Intent(this,PresenceService.class));return;}
  if(config==null){setup();return;}
  new AlertDialog.Builder(this).setTitle("Make this phone discoverable?").setMessage("Shares current IP addresses and opted-in listening services with your authenticated directory group. No GPS or screen access. A visible notification lets you stop it. The external host app must already be running.").setNegativeButton("Cancel",null).setPositiveButton("Enable",(d,w)->{
   if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED){requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},5);return;}startHost();
  }).show();
 }
 @Override public void onRequestPermissionsResult(int request,String[] perms,int[] grants){super.onRequestPermissionsResult(request,perms,grants);if(request==5&&grants.length>0&&grants[0]==PackageManager.PERMISSION_GRANTED)startHost();}
 private void startHost(){try{startForegroundService(new Intent(this,PresenceService.class));}catch(Exception e){toast("Host mode could not start.");}}
 private void refresh(){
  if(config==null){status.setText("Set up and enroll your phone");return;}if(loading||worker.isShutdown())return;
  loading=true;Config c=config;int g=generation;
  worker.execute(()->{List<JSONObject> list=null;String error=null;try{list=Directory.list(c);}catch(Exception e){error=e.getMessage()!=null&&e.getMessage().equals("Directory HTTP 401")?"Awaiting enrollment · copy request from setup":"Directory unavailable · cached status unknown";}
   final List<JSONObject> data=list;final String failure=error;
   ui.post(()->{if(g!=generation||isFinishing()||isDestroyed())return;loading=false;current=data!=null;
    if(current){hosts=data;int online=0;for(JSONObject d:hosts)if(d.optBoolean("online"))online++;status.setText("Directory online · "+online+"/"+hosts.size()+" reporting");}
    else status.setText(failure);redraw();});
  });
 }
 private void redraw(){
  rows.removeAllViews();if(hosts.isEmpty()){rows.addView(text(current?"No devices have reported yet.":"No directory data yet.",15,GRAY));return;}
  List<JSONObject> sorted=new ArrayList<>(hosts);sorted.sort(Comparator.comparing((JSONObject d)->!d.optBoolean("online")).thenComparing(d->d.optString("name"),String.CASE_INSENSITIVE_ORDER));
  for(JSONObject d:sorted){
   LinearLayout card=column();card.setPadding(dp(12),dp(8),dp(12),dp(8));card.setBackgroundColor(Color.WHITE);LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.bottomMargin=dp(8);rows.addView(card,lp);
   boolean self=config!=null&&config.id.equals(d.optString("identity")),online=current&&d.optBoolean("online");
   TextView title=text(d.optString("name")+(self?" (this phone)":""),18,BLUE);title.setTypeface(null,1);card.addView(title);
   String state=current?(online?"● Online":"● Offline"):"● Unknown";
   card.addView(text(state,14,!current?GRAY:online?GREEN:RED));
   SimpleDateFormat fmt=new SimpleDateFormat("dd MMM HH:mm:ss z",Locale.getDefault());
   card.addView(text("Last seen: "+fmt.format(new Date((long)(d.optDouble("last_seen")*1000))),13,GRAY));
   JSONObject services=d.optJSONObject("services");if(services==null||services.length()==0){card.addView(text("No advertised remote services",13,GRAY));continue;}
   LinearLayout icons=row();for(String k:Directory.SERVICES)if(services.has(k)){Button b=button(k.toUpperCase(Locale.ROOT),v->connect(d.optString("identity"),k));b.setEnabled(online&&!self);weight(icons,b);}card.addView(icons);
  }
 }
 private void connect(String target,String kind){
  if(!current||config==null)return;Config c=config;int g=generation;status.setText("Checking direct route…");
  worker.execute(()->{try{JSONObject d=Directory.lookup(c,target,kind);String address=Routes.resolve(this,d,kind);int port=d.getJSONObject("services").getInt(kind);
   ui.post(()->{if(g==generation&&visible&&!isDestroyed()){status.setText("Direct service reachable");handoff(kind,address,port);}});
  }catch(Exception e){ui.post(()->{if(g==generation&&visible&&!isDestroyed()){status.setText("No reachable direct service");toast("No direct connection. No relay was attempted.");}});}});
 }
 private boolean startPackage(String pkg){try{Intent i=getPackageManager().getLaunchIntentForPackage(pkg);if(i==null)return false;startActivity(i);return true;}catch(Exception e){return false;}}
 private void openManual(String pkg,String missing){if(!startPackage(pkg))toast(missing);}
 private boolean uri(String scheme,String endpoint){
  Intent i=new Intent(Intent.ACTION_VIEW,Uri.parse(scheme+"://"+endpoint));try{if(i.resolveActivity(getPackageManager())!=null){startActivity(Intent.createChooser(i,"Open "+scheme.toUpperCase(Locale.ROOT)+" client"));return true;}}catch(Exception ignored){}return false;
 }
 private void handoff(String kind,String address,int port){
  String endpoint=Routes.endpoint(address,port);
  if("ssh".equals(kind)){
   new AlertDialog.Builder(this).setTitle("SSH · "+endpoint).setItems(new String[]{"Open SSH URI handler","Open Termux (copy command)"},(d,w)->{
    if(w==0){if(!uri("ssh",endpoint))toast("No SSH URI handler. Use Termux instead.");}
    else{copy("SSH connection","ssh -p "+port+" "+address);openManual("com.termux","Install Termux and OpenSSH; then paste the copied command.");toast("SSH command copied; paste in Termux.");}
   }).show();return;
  }
  if("vnc".equals(kind)&&uri("vnc",endpoint))return;
  if("rdp".equals(kind)&&uri("rdp",endpoint))return;
  copy("Direct endpoint",endpoint);
  String[] packages="ru".equals(kind)?new String[]{"com.remoteutilities.mviewer"}:"vnc".equals(kind)?new String[]{"com.iiordanov.freebVNC","com.iiordanov.bVNC"}:new String[]{"com.microsoft.rdc.androidx","com.iiordanov.freeaRDP"};
  for(String pkg:packages)if(startPackage(pkg)){toast("Direct endpoint copied. Select direct IP connection and paste it in the viewer.");return;}
  toast("Matching viewer not found. Direct endpoint copied.");
 }
 private void teamViewer(){new AlertDialog.Builder(this).setTitle("TeamViewer").setMessage("TeamViewer uses its own connection setup. For a direct LAN connection use an enabled PC's IP address. Vendor-ID sessions may use TeamViewer infrastructure; Commander neither brokers nor relays them. Android TeamViewer Host is not advertised as a direct-IP service.").setPositiveButton("Open TeamViewer",(d,w)->openManual("com.teamviewer.teamviewer.market.mobile","Install TeamViewer Remote Control.")).setNegativeButton("Cancel",null).show();}
}
