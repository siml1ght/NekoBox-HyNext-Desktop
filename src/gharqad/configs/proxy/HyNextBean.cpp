#include <nekobox/dataStore/ProxyEntity.hpp>
#include <nekobox/configs/proxy/AbstractBeanExtra.hpp>
#include <nekobox/configs/proxy/includes.h>

#include <QJsonObject>
#include <QUrl>
#include <QUrlQuery>

namespace Configs {

    static bool parseHyNextBool(const QString &raw, bool def) {
        const auto v = raw.trimmed().toLower();
        if (v == "1" || v == "true" || v == "yes" || v == "on") return true;
        if (v == "0" || v == "false" || v == "no" || v == "off") return false;
        return def;
    }

    static bool parseHyNextNodeBool(const Configs::Data::Node &obj, const char *key, bool def) {
        if (!obj.contains(key)) return def;
        const auto &v = obj[key];
        if (v.isBool()) return v.toBool();
        return def;
    }

    static int parseHyNextNodeInt(const Configs::Data::Node &obj, const char *key, int def) {
        if (!obj.contains(key)) return def;
        const auto n = obj[key].toInt();
        return n > 0 ? n : def;
    }

    static QString parseHyNextNodeString(const Configs::Data::Node &obj, const char *key, const QString &def) {
        if (!obj.contains(key)) return def;
        const auto s = obj[key].toString();
        return s.isEmpty() ? def : s;
    }

    bool HyNextBean::TryParseLink(const QString &link) {
        using namespace From_Link;
        QString cleaned = link.trimmed();
        while (cleaned.startsWith('"') || cleaned.startsWith('\'') || cleaned.startsWith('`')) {
            cleaned.remove(0, 1);
        }
        while (cleaned.endsWith('"') || cleaned.endsWith('\'') || cleaned.endsWith('`')) {
            cleaned.chop(1);
        }
        cleaned = cleaned.trimmed();

        auto url = QUrl(cleaned);
        if (!url.isValid() || url.scheme().compare("hynext", Qt::CaseInsensitive) != 0) {
            return false;
        }
        auto query = GetQuery(url);
        add_default_fields(url, entity);

        const QString user = url.userName(QUrl::FullyDecoded);
        const QString pass = url.password(QUrl::FullyDecoded);
        psk = pass.isEmpty() ? user : (user + ":" + pass);

        if (entity->serverPort <= 0) entity->serverPort = 19443;

        transport = GetQueryValue(query, "transport", "auto").trimmed().toLower();
        if (transport != "auto" && transport != "quic" && transport != "tcp") {
            transport = "auto";
        }
        quic_obfs = parseHyNextBool(GetQueryValue(query, "obfs", ""), true);
        quic_obfs_psk = GetQueryValue(query, "obfs_psk", "").trimmed();
        quic_obfs_mode = GetQueryValue(query, "obfs_mode", "raw").trimmed().toLower();
        if (quic_obfs_mode != "stun" && quic_obfs_mode != "raw" && quic_obfs_mode != "dtls") {
            quic_obfs_mode = "raw";
        }
        quic_obfs_v2 = parseHyNextBool(GetQueryValue(query, "obfs_v2", ""), false);
        udp_port_range = GetQueryValue(query, "udp_range", "").trimmed();
        pool = GetQueryIntValue(query, "pool", 2);
        if (pool < 1) pool = 1;
        if (pool > 8) pool = 8;

        use_tls = parseHyNextBool(GetQueryValue(query, "tls", ""), true);
        sni = GetQueryValue(query, "sni", "").trimmed();
        if (sni.isEmpty()) {
            sni = GetQueryValue(query, "tls_sni", "").trimmed();
        }
        fingerprint = GetQueryValue(query, "fp", "auto").trimmed().toLower();
        if (fingerprint != "auto" && fingerprint != "chrome" && fingerprint != "firefox" && fingerprint != "go") {
            fingerprint = "auto";
        }
        tls_desync = parseHyNextBool(GetQueryValue(query, "desync", ""), true);
        insecure = parseHyNextBool(GetQueryValue(query, "insecure", ""), false);
        burst_smear = parseHyNextBool(GetQueryValue(query, "smear", ""), true);
        send_hello = parseHyNextBool(GetQueryValue(query, "hello", ""), true);
        mux = parseHyNextBool(GetQueryValue(query, "mux", ""), true);
        mimic_hop = parseHyNextBool(GetQueryValue(query, "mimic_hop", ""), true);
        max_rate_mbps = GetQueryIntValue(query, "max_rate", 180);
        if (max_rate_mbps <= 0) max_rate_mbps = 180;

        return !(psk.isEmpty() || entity->serverAddress.isEmpty());
    }

    QString HyNextBean::ToShareLink() const {
        using namespace Configs::To_Link;
        QUrl url;
        QUrlQuery query;
        url.setScheme("hynext");
        url.setUserName(psk, QUrl::DecodedMode);
        add_default_fields(url, this);

        if (!sni.isEmpty()) query.addQueryItem("sni", sni);
        if (!fingerprint.isEmpty() && fingerprint != "auto") query.addQueryItem("fp", fingerprint);
        if (!transport.isEmpty() && transport != "auto") query.addQueryItem("transport", transport);
        if (!udp_port_range.isEmpty()) query.addQueryItem("udp_range", udp_port_range);
        if (pool > 0 && pool != 2) query.addQueryItem("pool", QString::number(pool));
        if (!use_tls) query.addQueryItem("tls", "0");
        if (insecure) query.addQueryItem("insecure", "1");
        if (!quic_obfs) query.addQueryItem("obfs", "0");
        if (!quic_obfs_psk.isEmpty()) query.addQueryItem("obfs_psk", quic_obfs_psk);
        if (!quic_obfs_mode.isEmpty() && quic_obfs_mode != "raw") query.addQueryItem("obfs_mode", quic_obfs_mode);
        if (quic_obfs_v2) query.addQueryItem("obfs_v2", "1");
        if (!burst_smear) query.addQueryItem("smear", "0");
        if (!send_hello) query.addQueryItem("hello", "0");
        if (!mux) query.addQueryItem("mux", "0");
        if (!tls_desync) query.addQueryItem("desync", "0");
        if (!mimic_hop) query.addQueryItem("mimic_hop", "0");
        if (max_rate_mbps > 0 && max_rate_mbps != 180) query.addQueryItem("max_rate", QString::number(max_rate_mbps));

        url.setQuery(query);
        return url.toString(QUrl::FullyEncoded);
    }

    bool HyNextBean::TryParseJson(const Configs::Data::Node &obj) {
        using namespace Configs::From_Json;
        add_default_fields(this->entity, obj);
        psk = parseHyNextNodeString(obj, "psk", "");
        transport = parseHyNextNodeString(obj, "transport", "auto");
        quic_obfs = parseHyNextNodeBool(obj, "quic_obfs", true);
        quic_obfs_psk = parseHyNextNodeString(obj, "quic_obfs_psk", "");
        quic_obfs_mode = parseHyNextNodeString(obj, "quic_obfs_mode", "stun");
        quic_obfs_v2 = parseHyNextNodeBool(obj, "quic_obfs_v2", false);
        udp_port_range = parseHyNextNodeString(obj, "udp_port_range", "");
        pool = parseHyNextNodeInt(obj, "pool", 2);
        use_tls = parseHyNextNodeBool(obj, "tls", true);
        sni = parseHyNextNodeString(obj, "sni", "");
        fingerprint = parseHyNextNodeString(obj, "fingerprint", "auto");
        tls_desync = parseHyNextNodeBool(obj, "tls_desync", true);
        insecure = parseHyNextNodeBool(obj, "insecure", false);
        burst_smear = parseHyNextNodeBool(obj, "burst_smear", true);
        send_hello = parseHyNextNodeBool(obj, "send_hello", true);
        mux = parseHyNextNodeBool(obj, "mux", true);
        mimic_hop = parseHyNextNodeBool(obj, "mimic_hop", true);
        max_rate_mbps = parseHyNextNodeInt(obj, "max_rate_mbps", 180);
        return !psk.isEmpty();
    }

    bool HyNextBean::TryParseYaml(const Configs::Data::Node &obj) {
        return TryParseJson(obj);
    }

    CoreObjOutboundBuildResult HyNextBean::BuildCoreObjSingBox() const {
        CoreObjOutboundBuildResult result;
        using namespace To_CoreObj_box;
        QJsonObject outbound{
            {"psk", psk},
            {"transport", transport.isEmpty() ? "auto" : transport},
            {"quic_obfs", quic_obfs},
            {"quic_obfs_mode", quic_obfs_mode.isEmpty() ? "stun" : quic_obfs_mode},
            {"pool", pool > 0 ? pool : 2},
            {"tls", use_tls},
            {"fingerprint", fingerprint.isEmpty() ? "auto" : fingerprint},
            {"tls_desync", tls_desync},
            {"insecure", insecure},
            {"burst_smear", burst_smear},
            {"send_hello", send_hello},
            {"mux", mux},
            {"mimic_hop", mimic_hop},
            {"max_rate_mbps", max_rate_mbps > 0 ? max_rate_mbps : 180},
        };
        if (!quic_obfs_psk.isEmpty()) outbound["quic_obfs_psk"] = quic_obfs_psk;
        if (quic_obfs_v2) outbound["quic_obfs_v2"] = true;
        if (!udp_port_range.isEmpty()) outbound["udp_port_range"] = udp_port_range;
        if (!sni.isEmpty()) outbound["sni"] = sni;
        add_default_fields(outbound, this);
        result.outbound = outbound;
        return result;
    }

} // namespace Configs
