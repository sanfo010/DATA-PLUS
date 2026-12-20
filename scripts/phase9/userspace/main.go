// Three wireguard-go devices with in-memory TUNs and datagram transport.
// Only the private Unix control sockets are exposed, never a UDP listener.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

type packet struct {
	sender uint16
	data   []byte
}

var inbox = [3]chan packet{make(chan packet, 256), make(chan packet, 256), make(chan packet, 256)}

// A fresh transmission must have occurred before a timeout counts as a denial.
var sent [3]atomic.Uint64

type local struct {
	conn.Bind
	me   uint16
	done chan bool
}

func (l *local) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	done := make(chan bool)
	l.done = done
	return []conn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-inbox[l.me]:
			sizes[0] = copy(bufs[0], p.data)
			eps[0] = bindtest.ChannelEndpoint(p.sender + 1)
			return 1, nil
		}
	}}, port, nil
}

func (l *local) Close() error {
	if l.done != nil {
		close(l.done)
		l.done = nil
	}
	return nil
}

func (l *local) Send(bufs [][]byte, ep conn.Endpoint) error {
	to := uint16(ep.(bindtest.ChannelEndpoint)) - 1
	for _, buf := range bufs {
		inbox[to] <- packet{l.me, bytes.Clone(buf)}
		sent[l.me].Add(1)
	}
	return nil
}

func main() {
	tuns := []*tuntest.ChannelTUN{tuntest.NewChannelTUN(), tuntest.NewChannelTUN(), tuntest.NewChannelTUN()}
	for i, name := range []string{"wgdpdev0", "a", "b"} {
		transport := &local{Bind: bindtest.NewChannelBinds()[0], me: uint16(i)}
		d := device.NewDevice(tuns[i].TUN(), transport, device.NewLogger(device.LogLevelSilent, ""))
		defer d.Close()
		if e := d.Up(); e != nil {
			panic(e)
		}
		s, e := net.Listen("unix", "run/wireguard/"+name+".sock")
		if e != nil {
			panic(e)
		}
		defer s.Close()
		go func() {
			for {
				c, e := s.Accept()
				if e != nil {
					return
				}
				go d.IpcHandle(c)
			}
		}()
	}
	fmt.Println("READY")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		if scanner.Text() == "end" {
			break
		}
		v := strings.Fields(scanner.Text())
		if len(v) != 2 || (v[0] != "a" && v[0] != "b") {
			panic("invalid test device")
		}
		i := 1
		if v[0] == "b" {
			i = 2
		}
		a := netip.MustParseAddr("10.78.0.1")
		b := netip.MustParseAddr(v[1])
		p := tuntest.Ping(a, b)
		reply := tuntest.Ping(b, a)
		before := sent[i].Load()
		tuns[i].Outbound <- p
		select {
		case got := <-tuns[0].Inbound:
			if !bytes.Equal(got, p) {
				panic("different packet")
			}
			tuns[0].Outbound <- reply
			select {
			case r := <-tuns[i].Inbound:
				if !bytes.Equal(r, reply) {
					panic("unexpected return packet")
				}
				fmt.Println("received")
			case <-time.After(2 * time.Second):
				fmt.Println("reply-failed")
			}
		case <-time.After(1600 * time.Millisecond):
			if sent[i].Load() == before {
				panic("client did not send a WireGuard packet")
			}
			fmt.Println("blocked")
		}
	}
}
