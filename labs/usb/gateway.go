// DataPlus USB echo gateway. No OS tunnel, external listener, routing, DNS,
// disk keys or Supabase. This process handles one ephemeral USB session.
package main

import (
 "bufio"
 "bytes"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/base64"
 "encoding/binary"
 "encoding/hex"
 "errors"
 "fmt"
 "net"
 "os"
 "regexp"
 "strconv"
 "strings"
 "sync"
 "time"

 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/conn/bindtest"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun/tuntest"
)

var b64 = base64.StdEncoding
var bad = errors.New("rejected or incomplete laboratory exchange")
var payload = regexp.MustCompile("^DP9-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

// Adapt WireGuard datagrams to the private, length-bounded ADB stream.
type usb struct {
 conn.Bind
 outbound func([]byte) error
 incoming chan []byte
 closed chan struct{}
 mu sync.Mutex
}

func newUSB(send func([]byte) error) *usb {
 return &usb{Bind: bindtest.NewChannelBinds()[0], outbound:send, incoming: make(chan []byte,32)}
}
func (b *usb) Open(port uint16) ([]conn.ReceiveFunc,uint16,error) {
 b.mu.Lock()
 defer b.mu.Unlock()
 if b.closed != nil {return nil,0, bad}
 done := make(chan struct{})
 b.closed=done
 return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int,error) {
  select {
  case <-done: return 0,net.ErrClosed
  case p:= <-b.incoming:
    sizes[0]=copy(bufs[0],p)
    eps[0]=bindtest.ChannelEndpoint(1)
    return 1,nil
  }
 }},port,nil
}
func (b *usb) Close() error {
 b.mu.Lock()
 defer b.mu.Unlock()
 if b.closed!=nil {close(b.closed); b.closed=nil}
 return nil
}
func (b *usb) Send(bufs [][]byte, _ conn.Endpoint) error {
 for _,buf:=range bufs { if e:=b.outbound(buf);e!=nil{return e} }
 return nil
}

// Accept a single fixed-size IPv4 echo protocol. Addresses and UDP ports
// are swapped in pairs, preserving both Internet checksums.
func reply(pkt []byte) ([]byte,string) {
 if len(pkt)!=68 || pkt[0]!=0x45 || pkt[9]!=17 || binary.BigEndian.Uint16(pkt[2:4])!=68 ||
    binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 || !bytes.Equal(pkt[12:20],[]byte{10,78,0,10,10,78,0,1}) ||
    binary.BigEndian.Uint16(pkt[20:22])==0 || binary.BigEndian.Uint16(pkt[22:24])!=37900 ||
    binary.BigEndian.Uint16(pkt[24:26])!=48 || !payload.Match(pkt[28:]) {return nil,""}
 out:=bytes.Clone(pkt)
 copy(out[12:16],pkt[16:20]); copy(out[16:20],pkt[12:16])
 copy(out[20:22],pkt[22:24]); copy(out[22:24],pkt[20:22])
 return out,string(pkt[28:])
}

func counters(dev *device.Device) (uint64,uint64,bool) {
 raw,err:=dev.IpcGet()
 if err!=nil{return 0,0,false}
 var rx,tx,handshake uint64
 for _,line:=range strings.Split(raw,"\n"){
  k,v,_:=strings.Cut(line,"=")
  switch k {
  case "rx_bytes":rx,_=strconv.ParseUint(v,10,64)
  case "tx_bytes":tx,_=strconv.ParseUint(v,10,64)
  case "last_handshake_time_sec":handshake,_=strconv.ParseUint(v,10,64)
  }
 }
 return rx,tx,handshake!=0 && rx>0 && tx>0
}
func absent(dev *device.Device)bool{
 raw,err:=dev.IpcGet()
 return err==nil && !strings.Contains(raw,"public_key=")
}
func gateway(c net.Conn,ticket string)error{
 defer c.Close()
 c.SetDeadline(time.Now().Add(140*time.Second))
 scan:=bufio.NewScanner(c)
 scan.Buffer(make([]byte,4096),4096)
 if !scan.Scan(){return bad}
 h:=strings.Split(scan.Text()," ")
 if len(h)!=3 || h[0]!="HELLO" || h[1]!=ticket {return bad}
 pub,err:=b64.DecodeString(h[2])
 if err!=nil || len(pub)!=32 || bytes.Equal(pub,make([]byte,32)) || b64.EncodeToString(pub)!=h[2]{return bad}
 server,err:=ecdh.X25519().GenerateKey(rand.Reader)
 if err!=nil{return bad}
 bind:=newUSB(func(p []byte)error{
  _,e:=fmt.Fprintln(c,"D",b64.EncodeToString(p))
  return e
 })
 tun:=tuntest.NewChannelTUN()
 dev:=device.NewDevice(tun.TUN(),bind,device.NewLogger(device.LogLevelSilent,""))
 defer dev.Close()
 key:=hex.EncodeToString(pub)
 if dev.IpcSet("private_key="+hex.EncodeToString(server.Bytes())+"\npublic_key="+key+"\nallowed_ip=10.78.0.10/32\n")!=nil || dev.Up()!=nil{return bad}
 fmt.Fprintln(c,"KEY",b64.EncodeToString(server.PublicKey().Bytes()))
 lines:=make(chan string)
 done:=make(chan struct{})
 defer close(done)
 go func(){
   defer close(lines)
   for scan.Scan(){select{case lines<-scan.Text():case <-done:return}}
 }()
 var cut time.Time
 var last string
 var rx,tx uint64
 var challengeCount int
 seen:=make(map[uint64]bool)
 passed:=false
 for {
  select {
  case plain,ok:=<-tun.Inbound:
   if !ok || !cut.IsZero(){return bad}
   echo,msg:=reply(plain)
   if echo==nil {continue}
   last=msg
   select{case tun.Outbound<-echo:case <-time.After(2*time.Second):return bad}
  case line,ok:=<-lines:
   if !ok{return bad}
   if strings.HasPrefix(line,"D "){
     p,e:=b64.DecodeString(line[2:]);if e!=nil || len(p)<32 || len(p)>2048{return bad}
     if !cut.IsZero() && binary.LittleEndian.Uint32(p[:4])==4 && len(p)>32 {
        ctr:=binary.LittleEndian.Uint64(p[8:16])
        if !seen[ctr]{seen[ctr]=true;challengeCount++}
     }
     select{case bind.incoming<-p:case <-time.After(time.Second):return bad}
   }else if cut.IsZero() && last!="" && line=="REMOVE "+last {
     var active bool
     rx,tx,active=counters(dev)
     if !active || dev.IpcSet("public_key="+key+"\nremove=true\n")!=nil || !absent(dev){return bad}
     cut=time.Now()
     fmt.Fprintf(c,"CUT %d %d\n",rx,tx)
   }else if line=="CHECK" && !passed && !cut.IsZero() && time.Since(cut)>=time.Second && challengeCount>=3 && absent(dev) {
     select { case <-tun.Inbound: return bad; case <-time.After(350*time.Millisecond): }
     passed=true
     fmt.Fprintln(c,"PASS")
   }else if passed && line=="CLOSED" && absent(dev){
     fmt.Printf("VERIFIED %d %d %d\n",rx,tx,challengeCount)
     return nil
   }else{return bad}
  }
 }
}

func main(){
 in:=bufio.NewScanner(os.Stdin)
 if !in.Scan() || !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(in.Text()){os.Exit(2)}
 ticket:=in.Text()
 listener,e:=net.ListenTCP("tcp4",&net.TCPAddr{IP: net.IPv4(127,0,0,1)})
 if e!=nil{os.Exit(2)}
 listener.SetDeadline(time.Now().Add(150*time.Second))
 fmt.Println("READY",listener.Addr().(*net.TCPAddr).Port)
 client,e:=listener.Accept()
 listener.Close()
 if e!=nil || gateway(client,ticket)!=nil{os.Exit(1)}
}
