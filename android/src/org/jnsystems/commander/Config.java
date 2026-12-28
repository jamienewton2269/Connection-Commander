package org.jnsystems.commander;
import android.content.*;
import android.security.keystore.*;
import android.util.Base64;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;

final class Config {
 final String origin,id,name,token; final JSONObject services;
 static final String KEY="commander-device-token-v1";
 Config(String o,String i,String n,String t,JSONObject s){origin=o;id=i;name=n;token=t;services=s;}
 static String origin(String text)throws Exception{
  URI u=new URI(text.trim());
  if(!"https".equalsIgnoreCase(u.getScheme())||u.getHost()==null||u.getUserInfo()!=null||u.getQuery()!=null||u.getFragment()!=null||
      !(u.getPath()==null||u.getPath().isEmpty()||u.getPath().equals("/"))||u.getPort()==0||u.getPort()>65535)
   throw new IllegalArgumentException("Enter an HTTPS server origin");
  return "https://"+u.getRawAuthority();
 }
 static JSONObject parseServices(String text)throws Exception{
  JSONObject o=new JSONObject();if(text.trim().isEmpty())return o;
  for(String item:text.split(",")){String[] a=item.trim().split(":",-1);
   if(a.length!=2||!a[0].matches("ssh|vnc|rdp|ru")||o.has(a[0])||!a[1].matches("[0-9]{1,5}"))throw new IllegalArgumentException("Use ssh:8022, vnc:5900");
   int p=Integer.parseInt(a[1]);if(p<1||p>65535)throw new IllegalArgumentException("Invalid port");o.put(a[0],p);
  }return o;
 }
 static String formatServices(JSONObject o){StringBuilder s=new StringBuilder();for(String k:Directory.SERVICES)if(o.has(k)){if(s.length()>0)s.append(", ");s.append(k).append(":").append(o.optInt(k));}return s.toString();}
 static SharedPreferences prefs(Context c){return c.getSharedPreferences("commander",Context.MODE_PRIVATE);}
 static SecretKey key()throws Exception{
  KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
  if(ks.containsAlias(KEY))return (SecretKey)ks.getKey(KEY,null);
  KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
  g.init(new KeyGenParameterSpec.Builder(KEY,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());return g.generateKey();
 }
 static Config load(Context c)throws Exception{
  SharedPreferences p=prefs(c);if(!p.contains("token"))return null;
  String id=p.getString("id",""),o=origin(p.getString("origin",""));Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
  cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Base64.decode(p.getString("iv",""),Base64.DEFAULT)));
  cipher.updateAAD((o+"\n"+id).getBytes(StandardCharsets.UTF_8));
  String token=new String(cipher.doFinal(Base64.decode(p.getString("token",""),Base64.DEFAULT)),StandardCharsets.UTF_8);
  if(!token.matches("[A-Za-z0-9_-]{43}"))throw new SecurityException("Invalid saved identity");
  return new Config(o,id,p.getString("name","Android phone"),token,new JSONObject(p.getString("services","{}")));
 }
 static Config save(Context c,String o,String name,JSONObject services,boolean replace)throws Exception{
  o=origin(o);name=name.trim();if(name.isEmpty()||name.length()>80||name.matches(".*[\\p{Cntrl}].*"))throw new IllegalArgumentException("Enter device name");
  Config old=load(c);if(old!=null&&!old.origin.equals(o)&&!replace)throw new SecurityException("Changing server requires new identity");
  String id,token;if(old==null||replace){byte[] b=new byte[32],i=new byte[10];SecureRandom rng=new SecureRandom();rng.nextBytes(b);rng.nextBytes(i);token=Base64.encodeToString(b,Base64.URL_SAFE|Base64.NO_PADDING|Base64.NO_WRAP);id="android-"+hex(i);}else{id=old.id;token=old.token;}
  return persist(c,o,id,name,token,services);
 }
 static Config saveEnrolled(Context c,String o,String name,JSONObject services,JSONObject result)throws Exception{
  o=origin(o);name=name.trim();if(name.isEmpty()||name.length()>80||name.matches(".*[\\p{Cntrl}].*"))throw new IllegalArgumentException("Enter device name");
  String id=result.getString("identity"),token=result.getString("token");
  if(!id.matches("[A-Za-z0-9._-]{1,128}")||!token.matches("[A-Za-z0-9_-]{43}"))throw new SecurityException("Invalid enrollment");
  return persist(c,o,id,name,token,services);
 }
 private static Config persist(Context c,String o,String id,String name,String token,JSONObject services)throws Exception{
  Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key());cipher.updateAAD((o+"\n"+id).getBytes(StandardCharsets.UTF_8));
  byte[] enc=cipher.doFinal(token.getBytes(StandardCharsets.UTF_8));
  if(!prefs(c).edit().putString("origin",o).putString("id",id).putString("name",name).putString("services",services.toString()).putString("iv",Base64.encodeToString(cipher.getIV(),Base64.NO_WRAP)).putString("token",Base64.encodeToString(enc,Base64.NO_WRAP)).commit())throw new IllegalStateException("Could not save");
  return new Config(o,id,name,token,services);
 }
 static String hex(byte[] a){StringBuilder s=new StringBuilder();for(byte b:a)s.append(String.format(java.util.Locale.ROOT,"%02x",b&255));return s.toString();}
 String enrollment()throws Exception{return id+"\n"+hex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII)));}
}
