#pragma once

#include "AbstractBean.hpp"
#include "Preset.hpp"

namespace Configs {
    class HyNextBean : public AbstractBean {
    public:
        QString psk = "";
        QString transport = "auto";
        bool quic_obfs = true;
        QString quic_obfs_psk = "";
        QString quic_obfs_mode = "stun";
        bool quic_obfs_v2 = false;
        QString udp_port_range = "";
        int pool = 2;
        bool use_tls = true;
        QString sni = "";
        QString fingerprint = "auto";
        bool tls_desync = true;
        bool insecure = false;
        bool burst_smear = true;
        bool send_hello = true;
        bool mux = true;
        bool mimic_hop = true;
        int max_rate_mbps = 180;

        HyNextBean(Configs::ProxyEntity *entity) : AbstractBean(entity, 0) {}

        virtual QString type() const override {
            return "hynext";
        }

        INIT_BEAN_MAP
            ADD_MAP("psk", psk, string);
            ADD_MAP("transport", transport, string);
            ADD_MAP("quic_obfs", quic_obfs, boolean);
            ADD_MAP("quic_obfs_psk", quic_obfs_psk, string);
            ADD_MAP("quic_obfs_mode", quic_obfs_mode, string);
            ADD_MAP("quic_obfs_v2", quic_obfs_v2, boolean);
            ADD_MAP("udp_port_range", udp_port_range, string);
            ADD_MAP("pool", pool, integer);
            ADD_MAP("use_tls", use_tls, boolean);
            ADD_MAP("sni", sni, string);
            ADD_MAP("fingerprint", fingerprint, string);
            ADD_MAP("tls_desync", tls_desync, boolean);
            ADD_MAP("insecure", insecure, boolean);
            ADD_MAP("burst_smear", burst_smear, boolean);
            ADD_MAP("send_hello", send_hello, boolean);
            ADD_MAP("hy_mux", mux, boolean);
            ADD_MAP("mimic_hop", mimic_hop, boolean);
            ADD_MAP("max_rate_mbps", max_rate_mbps, integer);
        STOP_MAP

        CoreObjOutboundBuildResult BuildCoreObjSingBox() const override;

        bool TryParseLink(const QString &link) override;

        bool TryParseJson(const Configs::Data::Node &obj) override;

        bool TryParseYaml(const Configs::Data::Node &obj) override;

        QString ToShareLink() const override;
    };
} // namespace Configs
