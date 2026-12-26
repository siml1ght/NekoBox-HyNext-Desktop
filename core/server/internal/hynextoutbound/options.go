package hynextoutbound

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const TypeHyNext = "hynext"

type HyNextOutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	PSK              string             `json:"psk,omitempty"`
	Transport        string             `json:"transport,omitempty"`
	QUICObfs         *bool              `json:"quic_obfs,omitempty"`
	QUICObfsPSK      string             `json:"quic_obfs_psk,omitempty"`
	QUICObfsMode     string             `json:"quic_obfs_mode,omitempty"`
	QUICObfsV2       bool               `json:"quic_obfs_v2,omitempty"`
	UDPPortRange     string             `json:"udp_port_range,omitempty"`
	Pool             int                `json:"pool,omitempty"`
	TLS              *bool              `json:"tls,omitempty"`
	SNI              string             `json:"sni,omitempty"`
	Fingerprint      string             `json:"fingerprint,omitempty"`
	TLSDesync        *bool              `json:"tls_desync,omitempty"`
	Insecure         bool               `json:"insecure,omitempty"`
	BurstSmear       *bool              `json:"burst_smear,omitempty"`
	SendHello        *bool              `json:"send_hello,omitempty"`
	Mux              *bool              `json:"mux,omitempty"`
	MimicHop         *bool              `json:"mimic_hop,omitempty"`
	MaxRateMbps      int                `json:"max_rate_mbps,omitempty"`
	HandshakeTimeout badoption.Duration `json:"handshake_timeout,omitempty"`
	IOTimeout        badoption.Duration `json:"io_timeout,omitempty"`
	Network          option.NetworkList `json:"network,omitempty"`
}
