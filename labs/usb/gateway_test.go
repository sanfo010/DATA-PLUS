package main

import (
 "bufio"
 "bytes"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/hex"
 "fmt"
 "net"
 "strings"
 "testing"
 "time"
 "golang.zx2c4.com/wireguard/conn"
 "golang.zx2c4.com/wireguard/conn/bindtest"
 "golang.zx2c4.com/wireguard/device"
 "golang.zx2c4.com/wireguard/tun/tuntest"
)

const probe = "DP9-aaaaaaaa-bbbb-4ccc-8ddd-000000000001"
func packet() []byte {
 return append([]byte{0x45,0,0,68,0,0,0,0,64,17,0,0,10,78,0,10,10,78,0,1,0x50,0x51,0x94,0x0c,0,48,0,0},[]byte(probe)...)
}
func TestRejectOtherTraffic(t *testing.T){
 if echo,msg:=reply(packet());len(echo)!=68 || msg!=probe{t.Fatal("fixture rejected")}
 for _,idx:=range []int{0,3,6,9,12,15,16,19,23,25,28}{
   p:=packet();p[idx]^=1
   if echo,_:=reply(p);echo!=nil{t.Fatal("unsupported packet accepted",idx)}
 }
}
func TestBadTicket(t *testing.T){
 a,b:=net.Pipe()
 defer b.Close()
 go fmt.Fprintln(b,"HELLO wrong invalid")
 if gateway(a,"correct")==nil{t.Fatal("accepted invalid session")}
}
type clientBind struct{*usb}
func (b *clientBind) ParseEndpoint(string)(conn.Endpoint,error){return bindtest.ChannelEndpoint(1),nil}

func TestWireGuardAndCutoff(t *testing.T){
 // Use the production USB protocol and independent WireGuard instances.
 listener,e:=net.Listen("tcp4","127.0.0.1:0")
 if e!=nil{t.Fatal(e)}
 defer listener.Close()
 tkt:="00000000000000000000000000000000"
 exit:=make(chan error,1)
 go func(){c,e:=listener.Accept();if e!=nil{exit<-e;return};exit<-gateway(c,tkt)}()
 c,e:=net.Dial("tcp4",listener.Addr().String())
 if e!=nil{t.Fatal(e)}
 defer c.Close()
 c.SetDeadline(time.Now().Add(15*time.Second))
 key,e:=ecdh.X25519().GenerateKey(rand.Reader)
 if e!=nil{t.Fatal(e)}
 fmt.Fprintln(c,"HELLO",tkt,b64.EncodeToString(key.PublicKey().Bytes()))
 scan:=bufio.NewScanner(c)
 if !scan.Scan() || !strings.HasPrefix(scan.Text(),"KEY "){t.Fatal("key exchange failed")}
 pub,e:=b64.DecodeString(scan.Text()[4:])
 if e!=nil{t.Fatal("invalid response")}
 bind:=&clientBind{newUSB(func(p []byte)error{_,e:=fmt.Fprintln(c,"D",b64.EncodeToString(p));return e})}
 ctrl:=make(chan string,4)
 go func(){
   defer close(ctrl)
   for scan.Scan(){
    s:=scan.Text()
    if strings.HasPrefix(s,"D "){
       d,e:=b64.DecodeString(s[2:]);if e!=nil{return}
       bind.incoming<-d
    }else{ctrl<-s}
   }
 }()
 tun:=tuntest.NewChannelTUN()
 dev:=device.NewDevice(tun.TUN(),bind,device.NewLogger(device.LogLevelSilent,""))
 defer dev.Close()
 if dev.IpcSet("private_key="+hex.EncodeToString(key.Bytes())+"\npublic_key="+hex.EncodeToString(pub)+"\nendpoint=1\nallowed_ip=10.78.0.1/32\n")!=nil || dev.Up()!=nil{t.Fatal("client init")}
 tun.Outbound<-packet()
 select{
 case p:=<-tun.Inbound:
   expected,_:=reply(packet());if !bytes.Equal(expected,p){t.Fatal("incorrect echo")}
 case <-time.After(7*time.Second): t.Fatal("no encrypted response")
 }
 fmt.Fprintln(c,"REMOVE",probe)
 if !strings.HasPrefix(<-ctrl,"CUT "){t.Fatal("no verified removal")}
 for i:=0;i<4;i++{
    p:=packet();p[len(p)-1]='2'
    tun.Outbound<-p
    select{case <-tun.Inbound:t.Fatal("traffic after revoke");case <-time.After(350*time.Millisecond):}
 }
 fmt.Fprintln(c,"CHECK")
 if <-ctrl!="PASS"{t.Fatal("cutoff not proven")}
 fmt.Fprintln(c,"CLOSED")
 if <-exit!=nil{t.Fatal("server did not complete")}
}
