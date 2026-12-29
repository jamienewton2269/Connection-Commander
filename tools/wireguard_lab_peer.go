// Disposable interoperability fixture: official wireguard-go + userspace TCP.
// Never a production peer. Public RFC7748 keys, loopback UDP only.
package main

import (
 "bufio"
 "context"
 "crypto/rand"
 "crypto/sha256"
 "fmt"
 "io"
 "log"
 "net"
 "net/netip"
 "os"
 "strconv"
 "sync"
 "time"

 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun/netstack"
)

type localBind struct {
 mu sync.Mutex
 socket *net.UDPConn
}
func (b *localBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
 b.mu.Lock()
 defer b.mu.Unlock()
 if b.socket != nil { return nil, 0, conn.ErrBindAlreadyOpen }
 s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1), Port:int(port)})
 if err != nil { return nil, 0, err }
 b.socket = s
 recv := func(pkts [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
  n, addr, err := s.ReadFromUDPAddrPort(pkts[0])
  if err != nil { return 0, err }
  sizes[0] = n
  eps[0] = &conn.StdNetEndpoint{AddrPort:netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
  return 1, nil
 }
 return []conn.ReceiveFunc{recv}, uint16(s.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *localBind) Close() error {
 b.mu.Lock()
 defer b.mu.Unlock()
 if b.socket == nil { return nil }
 err := b.socket.Close()
 b.socket = nil
 return err
}
func (*localBind) SetMark(uint32) error { return nil }
func (*localBind) BatchSize() int { return 1 }
func (*localBind) ParseEndpoint(s string) (conn.Endpoint, error) {
 a, err := netip.ParseAddrPort(s)
 if err != nil || a.Addr() != netip.MustParseAddr("127.0.0.1") {
  return nil, fmt.Errorf("loopback endpoint required")
 }
 return &conn.StdNetEndpoint{AddrPort:a}, nil
}
func (b *localBind) Send(bufs [][]byte, ep conn.Endpoint) error {
 b.mu.Lock()
 defer b.mu.Unlock()
 a, ok := ep.(*conn.StdNetEndpoint)
 if !ok || a.Addr() != netip.MustParseAddr("127.0.0.1") {
  return fmt.Errorf("loopback endpoint required")
 }
 if b.socket == nil { return net.ErrClosed }
 for _, p := range bufs {
  if _, err := b.socket.WriteToUDPAddrPort(p, a.AddrPort); err != nil { return err }
 }
 return nil
}
func (b *localBind) port() int {
 b.mu.Lock()
 defer b.mu.Unlock()
 return b.socket.LocalAddr().(*net.UDPAddr).Port
}
func echo(l net.Listener) {
 for {
  c, err := l.Accept()
  if err != nil { return }
  func() {
   defer c.Close()
   c.SetDeadline(time.Now().Add(4*time.Second))
   var challenge [32]byte
   if _, err := io.ReadFull(c, challenge[:]); err != nil { return }
   sum := sha256.Sum256(challenge[:])
   c.Write(sum[:])
  }()
 }
}
func portArg(s string) uint16 {
 p, err := strconv.Atoi(s)
 if err != nil || p < 1 || p > 65535 { log.Fatal("invalid port") }
 return uint16(p)
}
func doViewer(stack *netstack.Net, allowed, denied uint16) {
 ip := netip.MustParseAddr("10.222.253.1")
 deadline := time.Now().Add(12*time.Second)
 for {
  ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
  c, err := stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, allowed))
  cancel()
  if err != nil {
   if time.Now().After(deadline) { log.Fatal("approved host TCP connection failed") }
   time.Sleep(200*time.Millisecond)
   continue
  }
  c.SetDeadline(time.Now().Add(4*time.Second))
  var challenge, response [32]byte
  if _, err := rand.Read(challenge[:]); err != nil { log.Fatal(err) }
  if _, err := c.Write(challenge[:]); err != nil { log.Fatal(err) }
  if _, err := io.ReadFull(c, response[:]); err != nil { log.Fatal(err) }
  c.Close()
  if response != sha256.Sum256(challenge[:]) { log.Fatal("host challenge failed") }
  break
 }
 ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
 c, err := stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip, denied))
 timedOut := ctx.Err() == context.DeadlineExceeded
 cancel()
 if err == nil { c.Close(); log.Fatal("unapproved host listener reachable") }
 if !timedOut { log.Fatal("denied port failed before deadline, not proof of filtering") }
 fmt.Printf("PASS: real encrypted inbound TCP %d; live TCP %d blocked\n", allowed, denied)
}
func main() {
 viewer := len(os.Args) == 5 && os.Args[1] == "--disposable-viewer-lab"
 if !viewer && (len(os.Args) != 2 || os.Args[1] != "--disposable-lab") { log.Fatal("disposable lab only") }
 ip := netip.MustParseAddr("10.222.253.2")
 tun, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1100)
 if err != nil { log.Fatal(err) }
 bind := new(localBind)
 dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, ""))
 defer dev.Close()
 // Public RFC7748 Bob private key and Alice public key. Loopback lab only.
 config := "private_key=5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb\nlisten_port=0\npublic_key=8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a\nallowed_ip=10.222.253.1/32\n"
 if viewer { config += fmt.Sprintf("endpoint=127.0.0.1:%d\n", portArg(os.Args[2])) }
 if err := dev.IpcSet(config); err != nil { log.Fatal(err) }
 if err := dev.Up(); err != nil { log.Fatal(err) }
 for _, port := range []uint16{49000,49001} {
  l, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(ip, port))
  if err != nil { log.Fatal(err) }
  defer l.Close()
  go echo(l)
 }
 fmt.Printf("READY %d\n", bind.port())
 if viewer {
  start := make(chan string, 1)
  go func(){ s, _ := bufio.NewReader(os.Stdin).ReadString('\n'); start <- s }()
  select {
  case s := <-start:
   if s != "GO\n" && s != "GO\r\n" { log.Fatal("missing start command") }
  case <-time.After(30*time.Second): log.Fatal("start timeout")
  }
  doViewer(stack, portArg(os.Args[3]), portArg(os.Args[4]))
  return
 }
 // Exit when parent closes stdin; watchdog also bounds orphan lifetime.
 done := make(chan struct{})
 go func(){ io.Copy(io.Discard, os.Stdin); close(done) }()
 select { case <-done: case <-time.After(60*time.Second): }
}
