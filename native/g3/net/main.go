// SPDX-License-Identifier: GPL-2.0-or-later
// IPv4 user-mode network helper. The only packet transport is a private parent/child stdio pair.
// Never listen for administration, open a TAP, change a route, or configure the Windows firewall.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/containers/gvisor-tap-vsock/pkg/virtualnetwork"
)

type pipe struct {
	r io.Reader
	w io.Writer
}
func (p pipe) Read(b []byte) (int,error) { return p.r.Read(b) }
func (p pipe) Write(b []byte) (int,error) { return p.w.Write(b) }
func (pipe) Close() error { return nil }
func (pipe) LocalAddr() net.Addr { return &net.UnixAddr{Name:"chrix-parent",Net:"stdio"} }
func (pipe) RemoteAddr() net.Addr { return &net.UnixAddr{Name:"chrix-worker",Net:"stdio"} }
func (pipe) SetDeadline(time.Time) error { return nil }
func (pipe) SetReadDeadline(time.Time) error { return nil }
func (pipe) SetWriteDeadline(time.Time) error { return nil }

func run() error {
	fast := false
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--fast" {
		fast = true
		args = args[1:]
	}
	fw:=map[string]string{}
	for _,s:=range args { // hostIP:hostPort=guestPort; an explicit binding, never an implicit wildcard
		proto:="";if strings.HasPrefix(s,"udp:"){proto="udp:";s=strings.TrimPrefix(s,"udp:")}
		parts:=strings.SplitN(s,"=",2);if len(parts)!=2{return fmt.Errorf("invalid port publication")}
		h,p,e:=net.SplitHostPort(parts[0]);if e!=nil||net.ParseIP(h).To4()==nil{return fmt.Errorf("IPv4 listen address required")}
		hp,e:=strconv.ParseUint(p,10,16);gp,f:=strconv.ParseUint(parts[1],10,16);if e!=nil||f!=nil||hp==0||gp==0{return fmt.Errorf("invalid port")}
		fw[proto+net.JoinHostPort(h,strconv.Itoa(int(hp)))]=net.JoinHostPort("192.168.127.2",strconv.Itoa(int(gp)))
	}
	inFlight := 32
	if fast {
		inFlight = 256
	}
	config:=types.Configuration{MTU:1500,Subnet:"192.168.127.0/24",GatewayIP:"192.168.127.1",GatewayMacAddress:"5a:94:ef:e4:0c:dd",DHCPStaticLeases:map[string]string{"192.168.127.2":"02:00:00:00:03:01"},GatewayVirtualIPs:[]string{"192.168.127.254"},NAT:map[string]string{"192.168.127.254":"127.0.0.1"},Forwards:fw,TCPMaxInFlight:inFlight,TCPConnectTimeout:10}
	config.DNS=[]types.Zone{{Name:"chrix.internal.",Protected:true,Records:[]types.Record{{Name:"host",IP:net.IPv4(192,168,127,254)}}}}
	v,err:=virtualnetwork.New(&config);if err!=nil{return err};defer v.Close()
	var transport pipe
	if fast {
		transport = pipe{r: bufio.NewReaderSize(os.Stdin, 256*1024), w: os.Stdout}
	} else {
		transport = pipe{r: os.Stdin, w: os.Stdout}
	}
	return v.AcceptQemu(context.Background(), transport)
}
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
