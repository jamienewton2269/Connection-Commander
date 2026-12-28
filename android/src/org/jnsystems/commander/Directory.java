package org.jnsystems.commander;
import java.io.*;import java.net.*;import java.nio.charset.StandardCharsets;import java.util.*;import javax.net.ssl.HttpsURLConnection;import org.json.*;
final class Directory {
 static final String[] SERVICES={"rdp","ru","ssh","vnc"};
 static JSONObject request(Config c,String path,JSONObject data)throws Exception{
  if(!path.equals("/v1/list")&&!path.equals("/v1/lookup")&&!path.equals("/v1/report"))throw new IllegalArgumentException("Invalid endpoint");
  return post(c.origin,path,data,c);
 }
 static JSONObject redeem(String origin,String code)throws Exception{
  if(!code.matches("[A-Za-z0-9_-]{43}"))throw new IllegalArgumentException("Invalid invitation");
  JSONObject result=post(Config.origin(origin),"/v1/enroll",new JSONObject().put("invitation",code),null);
  if(!result.getString("identity").matches("[A-Za-z0-9._-]{1,128}")||!result.getString("token").matches("[A-Za-z0-9_-]{43}"))throw new IOException("Invalid enrollment response");
  return result;
 }
 private static JSONObject post(String origin,String path,JSONObject data,Config c)throws Exception{
  HttpsURLConnection h=(HttpsURLConnection)new URL(origin+path).openConnection();
  try{h.setInstanceFollowRedirects(false);h.setConnectTimeout(6500);h.setReadTimeout(6500);h.setRequestMethod("POST");h.setDoOutput(true);
   h.setRequestProperty("Content-Type","application/json");if(c!=null){h.setRequestProperty("X-Device-ID",c.id);h.setRequestProperty("Authorization","Bearer "+c.token);}
   byte[] body=data.toString().getBytes(StandardCharsets.UTF_8);h.setFixedLengthStreamingMode(body.length);try(OutputStream s=h.getOutputStream()){s.write(body);}
   int code=h.getResponseCode();if(code!=200)throw new IOException("Directory HTTP "+code);
   ByteArrayOutputStream out=new ByteArrayOutputStream();try(InputStream in=h.getInputStream()){byte[] buf=new byte[2048];int n;while((n=in.read(buf))!=-1){if(out.size()+n>16384)throw new IOException("Response too large");out.write(buf,0,n);}}
   return new JSONObject(out.toString("UTF-8"));
  }finally{h.disconnect();}
 }
 static JSONObject services(JSONObject raw)throws Exception{JSONObject o=new JSONObject();for(String k:SERVICES)if(raw.has(k)){Object v=raw.get(k);if(!(v instanceof Integer)||((Integer)v)<1||((Integer)v)>65535)throw new IOException("Invalid service port");o.put(k,v);}return o;}
 static List<JSONObject> list(Config c)throws Exception{
  ArrayList<JSONObject> all=new ArrayList<>();String after="";
  for(int i=0;i<256;i++){JSONObject result=request(c,"/v1/list",new JSONObject().put("after",after));JSONArray entries=result.getJSONArray("devices");
   if(entries.length()>16)throw new IOException("Invalid page");
   for(int j=0;j<entries.length();j++){JSONObject d=entries.getJSONObject(j);String id=d.getString("identity"),name=d.getString("name");double seen=d.getDouble("last_seen");
    if(!id.matches("[A-Za-z0-9._-]{1,128}")||id.compareTo(after)<=0||name.length()<1||name.length()>128||!(d.get("online") instanceof Boolean)||!Double.isFinite(seen)||seen<0||seen>253402300799d)throw new IOException("Invalid host");
    d.put("services",services(d.getJSONObject("services")));all.add(d);after=id;}
   if(result.has("next")&&result.isNull("next"))return all;
   if(entries.length()==0||!after.equals(result.getString("next")))throw new IOException("Invalid cursor");
  }throw new IOException("Directory size limit exceeded");
 }
 static JSONObject lookup(Config c,String target,String kind)throws Exception{JSONObject d=request(c,"/v1/lookup",new JSONObject().put("identity",target));if(!target.equals(d.getString("identity"))||!d.getBoolean("online")||!services(d.getJSONObject("services")).has(kind))throw new IOException("Service no longer available");return d;}
 static void report(Config c,JSONArray addresses,JSONObject available)throws Exception{if(!request(c,"/v1/report",new JSONObject().put("name",c.name).put("addresses",addresses).put("services",available)).optBoolean("ok"))throw new IOException("Report rejected");}
}
