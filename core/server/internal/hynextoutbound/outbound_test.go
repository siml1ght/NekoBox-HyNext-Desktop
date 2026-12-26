package hynextoutbound

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	hy "github.com/siml1ght/Hy2-Next/hynext"

	"nekobox_core/internal/boxbox"
)

func boolPtr(v bool) *bool { return &v }

func TestHyNextOutboundE2EAndBoxCheck(t *testing.T) {
	// Echo TCP server
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Echo UDP server
	udpSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpSrv.WriteTo(buf[:n], addr)
		}
	}()

	psk := []byte("desktop-nekobox-test-psk-012345")
	qTLS, err := hy.ServerQUICTLSConfig("", "", "hynext-desktop.test")
	if err != nil {
		t.Fatalf("ServerQUICTLSConfig: %v", err)
	}
	t.Cleanup(func() { _ = hy.SetDefaultObfsMode(hy.ObfsModeAuto) })
	_ = hy.SetDefaultObfsMode(hy.ObfsModeAuto)

	qLn, err := hy.ListenQUICWithObfs("127.0.0.1:0", qTLS, psk)
	if err != nil {
		t.Fatalf("ListenQUICWithObfs: %v", err)
	}
	defer qLn.Close()

	srv, err := hy.NewProxyServer(hy.ProxyServerConfig{
		PSK:              psk,
		Profile:          hy.DefaultMimicProfile(),
		HopProfiles:      hy.BuiltinMimicProfiles(),
		HandshakeTimeout: 3 * time.Second,
		IOTimeout:        15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewProxyServer: %v", err)
	}
	go func() { _ = srv.ServeQUIC(qLn) }()

	host, portStr, err := net.SplitHostPort(qLn.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	outReg := include.OutboundRegistry()
	RegisterOutbound(outReg)

	// 1. Validate full boxbox.New JSON parsing with "type": "hynext"
	cfgJSON := map[string]any{
		"log": map[string]any{"level": "warn"},
		"outbounds": []any{
			map[string]any{
				"type":           "hynext",
				"tag":            "hynext-out",
				"server":         host,
				"server_port":    port,
				"psk":            string(psk),
				"transport":      "quic",
				"quic_obfs":      true,
				"quic_obfs_mode": "stun",
				"sni":            "hynext-desktop.test",
				"insecure":       true,
				"mimic_hop":      true,
			},
		},
	}
	rawCfg, _ := json.Marshal(cfgJSON)
	ctx := boxbox.Context(context.Background(), include.InboundRegistry(), outReg, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
	var opts option.Options
	if err := opts.UnmarshalJSONContext(ctx, rawCfg); err != nil {
		t.Fatalf("UnmarshalJSONContext: %v", err)
	}
	inst, err := boxbox.New(boxbox.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("boxbox.New: %v", err)
	}
	_ = inst.Close()

	// 2. Direct E2E TCP + UDP echo through NewOutbound
	ob, err := NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "hynext-test", HyNextOutboundOptions{
		ServerOptions: option.ServerOptions{
			Server:     host,
			ServerPort: uint16(port),
		},
		PSK:          string(psk),
		Transport:    "quic",
		QUICObfs:     boolPtr(true),
		QUICObfsMode: "stun",
		SNI:          "hynext-desktop.test",
		Insecure:     true,
		MimicHop:     boolPtr(true),
		Pool:         1,
	})
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	defer ob.(*Outbound).Close()

	// TCP echo
	conn, err := ob.DialContext(ctx, "tcp", M.ParseSocksaddr(tcpLn.Addr().String()))
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	defer conn.Close()
	msg := []byte("hello-nekobox-desktop-hynext-tcp")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("TCP mismatch: got %q want %q", got, msg)
	}

	// UDP echo
	pc, err := ob.ListenPacket(ctx, M.ParseSocksaddr(udpSrv.LocalAddr().String()))
	if err != nil {
		t.Fatalf("ListenPacket UDP: %v", err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	udpMsg := []byte("hello-nekobox-desktop-hynext-udp")
	udpDest := M.ParseSocksaddr(udpSrv.LocalAddr().String()).UDPAddr()
	if _, err := pc.WriteTo(udpMsg, udpDest); err != nil {
		t.Fatalf("UDP WriteTo: %v", err)
	}
	udpBuf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(udpBuf)
	if err != nil {
		t.Fatalf("UDP ReadFrom: %v", err)
	}
	if !bytes.Equal(udpBuf[:n], udpMsg) {
		t.Fatalf("UDP mismatch: got %q want %q", udpBuf[:n], udpMsg)
	}

	// 3. E2E TCP + UDP echo over DTLS 1.2 preamble + Obfs v3
	obDTLS, err := NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "hynext-dtls-test", HyNextOutboundOptions{
		ServerOptions: option.ServerOptions{
			Server:     host,
			ServerPort: uint16(port),
		},
		PSK:          string(psk),
		Transport:    "quic",
		QUICObfs:     boolPtr(true),
		QUICObfsMode: "dtls",
		SNI:          "hynext-desktop.test",
		Insecure:     true,
		MimicHop:     boolPtr(true),
		Pool:         1,
	})
	if err != nil {
		t.Fatalf("NewOutbound DTLS: %v", err)
	}
	defer obDTLS.(*Outbound).Close()

	dConn, err := obDTLS.DialContext(ctx, "tcp", M.ParseSocksaddr(tcpLn.Addr().String()))
	if err != nil {
		t.Fatalf("DTLS DialContext TCP: %v", err)
	}
	defer dConn.Close()
	dtlsMsg := []byte("hello-nekobox-desktop-hynext-dtls")
	if _, err := dConn.Write(dtlsMsg); err != nil {
		t.Fatalf("DTLS TCP write: %v", err)
	}
	dtlsGot := make([]byte, len(dtlsMsg))
	if _, err := io.ReadFull(dConn, dtlsGot); err != nil {
		t.Fatalf("DTLS TCP read: %v", err)
	}
	if !bytes.Equal(dtlsGot, dtlsMsg) {
		t.Fatalf("DTLS TCP mismatch: got %q want %q", dtlsGot, dtlsMsg)
	}

	dPC, err := obDTLS.ListenPacket(ctx, M.ParseSocksaddr(udpSrv.LocalAddr().String()))
	if err != nil {
		t.Fatalf("DTLS ListenPacket UDP: %v", err)
	}
	defer dPC.Close()
	_ = dPC.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := dPC.WriteTo(dtlsMsg, udpDest); err != nil {
		t.Fatalf("DTLS UDP WriteTo: %v", err)
	}
	dn, _, err := dPC.ReadFrom(udpBuf)
	if err != nil {
		t.Fatalf("DTLS UDP ReadFrom: %v", err)
	}
	if !bytes.Equal(udpBuf[:dn], dtlsMsg) {
		t.Fatalf("DTLS UDP mismatch: got %q want %q", udpBuf[:dn], dtlsMsg)
	}
}
