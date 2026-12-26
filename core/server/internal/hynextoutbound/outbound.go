package hynextoutbound

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	hy "github.com/siml1ght/Hy2-Next/hynext"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[HyNextOutboundOptions](registry, TypeHyNext, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	client     *hy.Outbound
	failover   *hy.FailoverDialer
	udpEnabled bool
}

func boolOrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options HyNextOutboundOptions) (adapter.Outbound, error) {
	if options.Server == "" {
		return nil, E.New("missing server address")
	}
	if options.ServerPort == 0 {
		return nil, E.New("missing server port")
	}
	if options.PSK == "" {
		return nil, E.New("missing hynext PSK")
	}
	options.UDPFragmentDefault = true

	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	transport := strings.ToLower(strings.TrimSpace(options.Transport))
	if transport == "" {
		transport = "auto"
	}
	switch transport {
	case "auto", "quic", "tcp":
	default:
		return nil, E.New("unsupported hynext transport: ", options.Transport)
	}

	quicObfs := boolOrDefault(options.QUICObfs, true)
	obfsMode := strings.ToLower(strings.TrimSpace(options.QUICObfsMode))
	if obfsMode == "" {
		obfsMode = string(hy.ObfsModeRaw)
	}
	switch hy.ObfsMode(obfsMode) {
	case hy.ObfsModeRaw, hy.ObfsModeSTUN, hy.ObfsModeDTLS:
	default:
		return nil, E.New("unsupported hynext quic_obfs_mode: ", options.QUICObfsMode)
	}

	poolSize := options.Pool
	if poolSize == 0 {
		poolSize = 2
	} else if poolSize < 1 {
		poolSize = 1
	} else if poolSize > 8 {
		poolSize = 8
	}

	useTLS := boolOrDefault(options.TLS, true)
	sni := strings.TrimSpace(options.SNI)
	if sni == "" {
		sni = options.Server
	}

	fp := strings.ToLower(strings.TrimSpace(options.Fingerprint))
	if fp == "" {
		fp = "auto"
	}
	switch fp {
	case "auto", "chrome", "firefox", "go":
	default:
		return nil, E.New("unsupported hynext fingerprint: ", options.Fingerprint)
	}

	tlsDesync := boolOrDefault(options.TLSDesync, true)
	var desync hy.PacketDesync
	if tlsDesync && fp != "go" {
		desync = hy.NewClientHelloSplitter()
	}

	burstSmear := boolOrDefault(options.BurstSmear, true)
	sendHello := boolOrDefault(options.SendHello, true)
	useMux := boolOrDefault(options.Mux, true)
	mimicHop := boolOrDefault(options.MimicHop, true)

	profile := hy.DefaultMimicProfile()
	var hopProfiles []*hy.MimicProfile
	if mimicHop {
		hopProfiles = hy.BuiltinMimicProfiles()
		if len(hopProfiles) > 0 {
			profile = hopProfiles[0]
		}
	}

	maxRateMbps := options.MaxRateMbps
	if maxRateMbps <= 0 {
		maxRateMbps = 180
	}

	hsTimeout := time.Duration(options.HandshakeTimeout)
	if hsTimeout <= 0 {
		hsTimeout = 5 * time.Second
	}
	ioTimeout := time.Duration(options.IOTimeout)
	if ioTimeout <= 0 {
		ioTimeout = 10 * time.Minute
	}

	var portRange hy.PortRange
	hasPortRange := false
	if prStr := strings.TrimSpace(options.UDPPortRange); prStr != "" {
		pr, perr := hy.ParsePortRange(prStr)
		if perr != nil {
			return nil, perr
		}
		portRange = pr
		hasPortRange = true
	}

	var obfsPSK []byte
	if quicObfs {
		rawObfsPSK := options.QUICObfsPSK
		if rawObfsPSK == "" {
			rawObfsPSK = options.PSK
		}
		obfsPSK = []byte(rawObfsPSK)
	}

	dialTCP := func(dctx context.Context, addr string) (net.Conn, error) {
		return outboundDialer.DialContext(dctx, N.NetworkTCP, M.ParseSocksaddr(addr))
	}

	tcpDial := func(dctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		if useTLS {
			return hy.DialUTLS13WithDialerContext(dctx, dialTCP, addr, sni, options.Insecure, fp, desync, timeout)
		}
		return dialTCP(dctx, addr)
	}

	quicDial := func(dctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		target := addr
		if hasPortRange {
			target = portRange.PickAddr(addr)
		}
		targetAddr := M.ParseSocksaddr(target)
		udpConn, uerr := outboundDialer.DialContext(dctx, N.NetworkUDP, targetAddr)
		if uerr != nil {
			return nil, uerr
		}
		remoteUDP := M.SocksaddrFromNet(udpConn.RemoteAddr()).UDPAddr()
		if remoteUDP == nil {
			_ = udpConn.Close()
			return nil, E.New("hynext: invalid resolved UDP remote address")
		}
		var pc net.PacketConn
		if !hasPortRange {
			pc = bufio.NewUnbindPacketConn(udpConn)
		} else {
			_ = udpConn.Close()
			pc, uerr = outboundDialer.ListenPacket(dctx, M.SocksaddrFromNet(remoteUDP))
			if uerr != nil {
				return nil, uerr
			}
		}
		return hy.DialQUICWithOptions(dctx, hy.QUICDialOptions{
			Addr:           target,
			RemoteAddr:     remoteUDP,
			PacketConn:     pc,
			ServerName:     sni,
			Insecure:       options.Insecure,
			ObfsPSK:        obfsPSK,
			ObfsMode:       hy.ObfsMode(obfsMode),
			ObfsLegacyV2:   options.QUICObfsV2,
			PortRange:      portRange,
			MaxRateMbps:    uint64(maxRateMbps),
			MaxIdleTimeout: ioTimeout,
			Timeout:        timeout,
		})
	}

	var (
		dialRemoteCtx func(context.Context, string) (net.Conn, error)
		fd            *hy.FailoverDialer
	)
	switch transport {
	case "quic":
		dialRemoteCtx = func(dctx context.Context, addr string) (net.Conn, error) {
			c, derr := quicDial(dctx, addr, hsTimeout)
			if derr == nil {
				logger.InfoContext(dctx, "hynext connected via quic (obfs=", quicObfs, ", mode=", obfsMode, ")")
			}
			return c, derr
		}
	case "tcp":
		dialRemoteCtx = func(dctx context.Context, addr string) (net.Conn, error) {
			c, derr := tcpDial(dctx, addr, hsTimeout)
			if derr == nil {
				logger.InfoContext(dctx, "hynext connected via tcp (fp=", fp, ")")
			}
			return c, derr
		}
	case "auto":
		fd = &hy.FailoverDialer{
			PrimaryName:         "quic",
			PrimaryTimeout:      hy.DefaultQUICProbeTimeout,
			PrimaryDialContext:  quicDial,
			FallbackName:        "tcp",
			FallbackDialContext: tcpDial,
			Cooldown:            hy.DefaultFailoverCooldown,
			OnSelect: func(selected string, fbErr error) {
				if fbErr != nil {
					logger.WarnContext(ctx, "hynext quic failed (", fbErr, "), fell back to ", selected)
				} else {
					logger.InfoContext(ctx, "hynext connected via ", selected)
				}
			},
		}
		dialRemoteCtx = func(dctx context.Context, addr string) (net.Conn, error) {
			return fd.DialContext(dctx, addr, hsTimeout)
		}
	}

	serverAddr := net.JoinHostPort(options.Server, strconv.Itoa(int(options.ServerPort)))
	client, err := hy.NewOutbound(hy.SOCKS5ClientConfig{
		ServerAddr:        serverAddr,
		PSK:               []byte(options.PSK),
		Profile:           profile,
		HopProfiles:       hopProfiles,
		HopDuration:       hy.DefaultHopDuration,
		HopBytes:          hy.DefaultHopBytes,
		BurstSmear:        burstSmear,
		SendHello:         sendHello,
		HandshakeTimeout:  hsTimeout,
		IOTimeout:         ioTimeout,
		Mux:               useMux,
		PoolSize:          poolSize,
		DialRemoteContext: dialRemoteCtx,
	})
	if err != nil {
		return nil, err
	}

	networkList := options.Network.Build()
	return &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(TypeHyNext, tag, networkList, options.DialerOptions),
		logger:     logger,
		client:     client,
		failover:   fd,
		udpEnabled: common.Contains(networkList, N.NetworkUDP),
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.DialContext(ctx, "tcp", destination.String())
	case N.NetworkUDP:
		conn, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(conn, destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !h.udpEnabled {
		return nil, E.New("UDP is disabled for hynext outbound")
	}
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.client.ListenPacket(ctx, "udp", destination.String())
}

func (h *Outbound) InterfaceUpdated() {
	if h.failover != nil {
		h.failover.ResetCooldown()
	}
	h.client.ResetSessions()
}

func (h *Outbound) Close() error {
	return h.client.Close()
}
