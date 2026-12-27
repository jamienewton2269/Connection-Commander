package org.jnsystems.commander;
import java.net.InetAddress;
public final class RouteChecks{
 static int n;
 static void check(boolean ok){n++;if(!ok)throw new AssertionError("Check "+n);}
 static void rejects(String s){try{Routes.numeric(s);throw new AssertionError("Accepted invalid address");}catch(IllegalArgumentException expected){n++;}catch(Exception expected){n++;}}
 static void originRejects(String s){try{Config.origin(s);throw new AssertionError("Accepted invalid URL");}catch(Exception expected){n++;}}
 public static void main(String[]args)throws Exception{
  check(Config.origin("https://broker.example/").equals("https://broker.example"));
  originRejects("http://broker.example");originRejects("https://a:b@broker.example");originRejects("https://broker.example/extra");originRejects("https://broker.example/?token=bad");
  check(!Routes.global(Routes.numeric("10.10.1.44")));check(!Routes.global(Routes.numeric("100.64.1.9")));check(!Routes.global(Routes.numeric("fd00::2")));check(Routes.global(Routes.numeric("1.1.1.1")));
  check(Routes.samePrefix(Routes.numeric("10.10.1.44"),Routes.numeric("10.10.55.2"),16));check(!Routes.samePrefix(Routes.numeric("10.10.1.44"),Routes.numeric("10.11.55.2"),16));
  check(Routes.samePrefix(Routes.numeric("fd00:1::2"),Routes.numeric("fd00:1::4"),64));check(Routes.endpoint("fd00::2",8022).equals("[fd00::2]:8022"));
  rejects("hostname.example");rejects("127.0.0.1");rejects("::1");rejects("169.254.1.1");rejects("fe80::1");rejects("224.0.0.1");rejects("0.0.0.0");rejects("10.0.0.999");rejects("10.0.0.01");rejects("10.0.0.1;cmd");
  System.out.println(n+" route/origin checks passed");
 }
}
