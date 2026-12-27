package org.jnsystems.commander;
import android.content.Context;import android.net.*;import java.net.*;import java.util.*;import org.json.*;
final class Routes{
 static InetAddress numeric(String v)throws Exception{
  if(v.contains(":")){if(!v.matches("[0-9A-Fa-f:.]+")||v.contains("%"))throw new IllegalArgumentException("Invalid IPv6");}
  else{if(!v.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))throw new IllegalArgumentException("Numeric IP required");for(String p:v.split("\\."))if(Integer.parseInt(p)>255||(p.length()>1&&p.charAt(0)=='0'))throw new IllegalArgumentException("Invalid IPv4");}
  InetAddress a=InetAddress.getByName(v);if(a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isMulticastAddress()||a.isLinkLocalAddress())throw new IllegalArgumentException("Invalid endpoint");return a;
 }
 static List<LinkAddress> links(Context c){ArrayList<LinkAddress> all=new ArrayList<>();ConnectivityManager cm=(ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);for(Network n:cm.getAllNetworks()){LinkProperties p=cm.getLinkProperties(n);if(p!=null)all.addAll(p.getLinkAddresses());}return all;}
 static boolean samePrefix(InetAddress a,InetAddress b,int bits){byte[] x=a.getAddress(),y=b.getAddress();if(x.length!=y.length||bits<=0||bits>=x.length*8)return false;for(int i=0;i<bits;i++)if(((x[i/8]^y[i/8])&(128>>(i%8)))!=0)return false;return true;}
 static boolean global(InetAddress a){byte[] b=a.getAddress();int x=b[0]&255,y=b[1]&255;if(b.length==16)return (x&224)==32&&!(x==32&&y==1&&(b[2]&255)==13&&(b[3]&255)==184);return x>0&&x<224&&x!=10&&x!=127&&!(x==100&&y>=64&&y<=127)&&!(x==172&&y>=16&&y<=31)&&!(x==192&&y==168)&&!(x==169&&y==254)&&!(x==192&&y==0)&&!(x==198&&(y==18||y==19||y==51))&&!(x==203&&y==0);}
 static List<InetAddress> addresses(Context c){LinkedHashSet<InetAddress> found=new LinkedHashSet<>();for(LinkAddress l:links(c))try{String raw=l.getAddress().getHostAddress();if(!raw.contains("%"))found.add(numeric(raw));}catch(Exception ignored){}return new ArrayList<>(found);}
 static JSONArray reportAddresses(Context c){JSONArray o=new JSONArray();for(InetAddress a:addresses(c)){if(o.length()>=32)break;o.put(a.getHostAddress());}return o;}
 static boolean probe(InetAddress a,int p,int t){try(Socket s=new Socket()){s.connect(new InetSocketAddress(a,p),t);return true;}catch(Exception e){return false;}}
 static JSONObject available(Context c,JSONObject configured)throws Exception{JSONObject o=new JSONObject();List<InetAddress> a=addresses(c);for(String k:Directory.SERVICES)if(configured.has(k)){int port=configured.getInt(k),checked=0;for(InetAddress addr:a){if(checked++>=8)break;if(probe(addr,port,250)){o.put(k,port);break;}}}return o;}
 static String resolve(Context c,JSONObject d,String kind)throws Exception{
  int port=d.getJSONObject("services").getInt(kind);JSONArray raw=d.getJSONArray("addresses");if(raw.length()>32)throw new IllegalArgumentException("Too many endpoints");
  final List<LinkAddress> local=links(c);ArrayList<InetAddress> candidates=new ArrayList<>();Map<InetAddress,Integer> rank=new HashMap<>();
  for(int i=0;i<raw.length();i++)try{InetAddress a=numeric(raw.getString(i));boolean same=false;for(LinkAddress l:local)if(samePrefix(a,l.getAddress(),l.getPrefixLength())){same=true;break;}if(same||global(a)){int r=(same?0:2)+(a instanceof Inet6Address?0:1);if(!rank.containsKey(a)){rank.put(a,r);candidates.add(a);}}}catch(Exception ignored){}
  Collections.sort(candidates,Comparator.comparingInt(rank::get));int tries=0;for(InetAddress a:candidates){if(tries++>=8)break;if(probe(a,port,1000))return a.getHostAddress();}
  throw new java.io.IOException("No direct route (no relay attempted)");
 }
 static String endpoint(String a,int p){return a.contains(":")?"["+a+"]:"+p:a+":"+p;}
}
