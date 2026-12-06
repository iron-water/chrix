// SPDX-License-Identifier: GPL-2.0-or-later
// IPv4 user-mode network helper. The only packet transport is a private parent/child stdio pair.
// Never listen for administration, open a TAP, change a route, or configure the Windows firewall.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/containers/gvisor-tap-vsock/pkg/virtualnetwork"
)

type pipe struct{}
func (pipe) Read(p []byte) (int,error) { return os.Stdin.Read(p) }
func (pipe) Write(p []byte) (int,error) { return os.Stdout.Write(p) }
func (pipe) Close() error { return nil }
func (pipe) LocalAddr() net.Addr { return &net.UnixAddr{Name:"chrix-parent",Net:"stdio"} }
func (pipe) RemoteAddr() net.Addr { return &net.UnixAddr{Name:"chrix-worker",Net:"stdio"} }
func (pipe) SetDeadline(time.Time) error { return nil }
func (pipe) SetReadDeadline(time.Time) error { return nil }
func (pipe) SetWriteDeadline(time.Time) error { return nil }

func run() error {
	fw:=map[string]string{}
	for _,s:=range os.Args[1:] { // hostIP:hostPort=guestPort; an explicit binding, never an implicit wildcard
		proto:="";if strings.HasPrefix(s,"udp:"){proto="udp:";s=strings.TrimPrefix(s,"udp:")}
		parts:=strings.SplitN(s,"=",2);if len(parts)!=2{return fmt.Errorf("invalid port publication")}
		h,p,e:=net.SplitHostPort(parts[0]);if e!=nil||net.ParseIP(h).To4()==nil{return fmt.Errorf("IPv4 listen address required")}
		hp,e:=strconv.ParseUint(p,10,16);gp,f:=strconv.ParseUint(parts[1],10,16);if e!=nil||f!=nil||hp==0||gp==0{return fmt.Errorf("invalid port")}
		fw[proto+net.JoinHostPort(h,strconv.Itoa(int(hp)))]=net.JoinHostPort("192.168.127.2",strconv.Itoa(int(gp)))
	}
	config:=types.Configuration{MTU:1500,Subnet:"192.168.127.0/24",GatewayIP:"192.168.127.1",GatewayMacAddress:"5a:94:ef:e4:0c:dd",DHCPStaticLeases:map[string]string{"192.168.127.2":"02:00:00:00:03:01"},GatewayVirtualIPs:[]string{"192.168.127.254"},NAT:map[string]string{"192.168.127.254":"127.0.0.1"},Forwards:fw,TCPMaxInFlight:32,TCPConnectTimeout:10}
	config.DNS=[]types.Zone{{Name:"chrix.internal.",Protected:true,Records:[]types.Record{{Name:"host",IP:net.IPv4(192,168,127,254)}}}}
	v,err:=virtualnetwork.New(&config);if err!=nil{return err};defer v.Close();return v.AcceptQemu(context.Background(),pipe{})
}
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
