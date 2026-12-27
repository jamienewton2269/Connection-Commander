package org.jnsystems.commander;
import android.app.*;import android.content.*;import android.content.pm.ServiceInfo;import android.os.*;import java.util.concurrent.*;import org.json.*;
public final class PresenceService extends Service{
 static volatile boolean running=false;
 static volatile String status="Host mode off";
 static final String CHANNEL="directory_presence";
 private ScheduledExecutorService worker;
 @Override public IBinder onBind(Intent i){return null;}
 @Override public int onStartCommand(Intent intent,int flags,int startId){
  if(intent!=null&&"STOP".equals(intent.getAction())){stopSelf();return START_NOT_STICKY;}
  if(running)return START_NOT_STICKY;
  NotificationManager nm=getSystemService(NotificationManager.class);
  if(!nm.areNotificationsEnabled()){status="Enable notifications for host mode";stopSelf();return START_NOT_STICKY;}
  nm.createNotificationChannel(new NotificationChannel(CHANNEL,"Directory presence",NotificationManager.IMPORTANCE_LOW));
  if(nm.getNotificationChannel(CHANNEL).getImportance()==NotificationManager.IMPORTANCE_NONE){status="Enable the presence notification";stopSelf();return START_NOT_STICKY;}
  Notification n=notification("Sharing current network presence");
  if(Build.VERSION.SDK_INT>=34)startForeground(1,n,ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);else startForeground(1,n);
  running=true;status="Starting host mode";
  worker=Executors.newSingleThreadScheduledExecutor();
  worker.scheduleWithFixedDelay(()->{
   if(!running)return;
   try{Config c=Config.load(this);if(c==null)throw new IllegalStateException();
    JSONObject available=Routes.available(this,c.services);Directory.report(c,Routes.reportAddresses(this),available);
    status="Host mode active · "+available.length()+" listening service(s)";
   }catch(Exception e){status="Host mode on · directory unavailable";}
   if(running)nm.notify(1,notification(status));
  },0,25,TimeUnit.SECONDS);
  return START_NOT_STICKY;
 }
 private Notification notification(String message){
  PendingIntent open=PendingIntent.getActivity(this,1,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  PendingIntent stop=PendingIntent.getService(this,2,new Intent(this,PresenceService.class).setAction("STOP"),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  return new Notification.Builder(this,CHANNEL).setContentTitle("Connection Commander · Host mode").setContentText(message)
    .setSmallIcon(android.R.drawable.ic_menu_share).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
    .addAction(new Notification.Action.Builder(null,"Stop sharing",stop).build()).build();
 }
 @Override public void onDestroy(){running=false;status="Host mode off · old entry expires within 90 seconds";if(worker!=null)worker.shutdownNow();stopForeground(STOP_FOREGROUND_REMOVE);super.onDestroy();}
}
