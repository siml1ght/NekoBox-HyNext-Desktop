#include <nekobox/ui/profile/edit_hynext.h>
#include <nekobox/configs/proxy/HyNextBean.hpp>
#include <nekobox/global/GuiUtils.hpp>

EditHyNext::EditHyNext(QWidget *parent) : QWidget(parent), ui(new Ui::EditHyNext) {
    ui->setupUi(this);
    ui->pool->setValidator(QRegExpValidator_Number);
    ui->max_rate_mbps->setValidator(QRegExpValidator_Number);
    connect(ui->preset, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int idx) {
        if (updatingPreset) return;
        applyPreset(idx);
    });
}

EditHyNext::~EditHyNext() {
    delete ui;
}

int EditHyNext::detectPresetIndex() const {
    const QString tr = ui->transport->currentText();
    const QString mode = ui->quic_obfs_mode->currentText();
    const int poolVal = ui->pool->text().toInt();
    const int rateVal = ui->max_rate_mbps->text().toInt();
    if (tr != "auto" || !ui->quic_obfs->isChecked() || poolVal != 2 || rateVal != 180 ||
        !ui->tls_desync->isChecked() || !ui->mux->isChecked() || !ui->send_hello->isChecked()) {
        return 0;
    }
    if (mode == "raw" && !ui->burst_smear->isChecked() && !ui->mimic_hop->isChecked()) return 1;
    if (mode == "stun" && ui->burst_smear->isChecked() && ui->mimic_hop->isChecked()) return 2;
    if (mode == "dtls" && ui->burst_smear->isChecked() && ui->mimic_hop->isChecked()) return 3;
    return 0;
}

void EditHyNext::applyPreset(int index) {
    if (index <= 0 || index > 3) return;
    updatingPreset = true;
    ui->transport->setCurrentText("auto");
    ui->quic_obfs->setChecked(true);
    ui->pool->setText("2");
    ui->max_rate_mbps->setText("180");
    ui->tls_desync->setChecked(true);
    ui->mux->setChecked(true);
    ui->send_hello->setChecked(true);
    if (index == 1) {
        ui->quic_obfs_mode->setCurrentText("raw");
        ui->burst_smear->setChecked(false);
        ui->mimic_hop->setChecked(false);
    } else if (index == 2) {
        ui->quic_obfs_mode->setCurrentText("stun");
        ui->burst_smear->setChecked(true);
        ui->mimic_hop->setChecked(true);
    } else if (index == 3) {
        ui->quic_obfs_mode->setCurrentText("dtls");
        ui->burst_smear->setChecked(true);
        ui->mimic_hop->setChecked(true);
    }
    updatingPreset = false;
}

void EditHyNext::onStart(std::shared_ptr<Configs::ProxyEntity> _ent) {
    this->ent = _ent;
    auto bean = this->ent->HyNextBean();

    updatingPreset = true;
    ui->psk->setText(bean->psk);
    ui->transport->setCurrentText(bean->transport.isEmpty() ? "auto" : bean->transport);
    ui->quic_obfs_mode->setCurrentText(bean->quic_obfs_mode.isEmpty() ? "stun" : bean->quic_obfs_mode);
    ui->quic_obfs_psk->setText(bean->quic_obfs_psk);
    ui->udp_port_range->setText(bean->udp_port_range);
    ui->sni->setText(bean->sni);
    ui->fingerprint->setCurrentText(bean->fingerprint.isEmpty() ? "auto" : bean->fingerprint);
    ui->pool->setText(QString::number(bean->pool > 0 ? bean->pool : 2));
    ui->max_rate_mbps->setText(QString::number(bean->max_rate_mbps > 0 ? bean->max_rate_mbps : 180));

    ui->quic_obfs->setChecked(bean->quic_obfs);
    ui->quic_obfs_v2->setChecked(bean->quic_obfs_v2);
    ui->use_tls->setChecked(bean->use_tls);
    ui->tls_desync->setChecked(bean->tls_desync);
    ui->insecure->setChecked(bean->insecure);
    ui->mux->setChecked(bean->mux);
    ui->mimic_hop->setChecked(bean->mimic_hop);
    ui->burst_smear->setChecked(bean->burst_smear);
    ui->send_hello->setChecked(bean->send_hello);
    ui->preset->setCurrentIndex(detectPresetIndex());
    updatingPreset = false;
}

bool EditHyNext::onEnd() {
    auto bean = ent->unlock(ent->HyNextBean());

    bean->psk = ui->psk->text().trimmed();
    bean->transport = ui->transport->currentText();
    bean->quic_obfs_mode = ui->quic_obfs_mode->currentText();
    bean->quic_obfs_v2 = ui->quic_obfs_v2->isChecked();
    bean->quic_obfs_psk = ui->quic_obfs_psk->text().trimmed();
    bean->udp_port_range = ui->udp_port_range->text().trimmed();
    bean->sni = ui->sni->text().trimmed();
    bean->fingerprint = ui->fingerprint->currentText();

    int poolVal = ui->pool->text().toInt();
    if (poolVal < 1) poolVal = 2;
    if (poolVal > 8) poolVal = 8;
    bean->pool = poolVal;

    int rateVal = ui->max_rate_mbps->text().toInt();
    if (rateVal <= 0) rateVal = 180;
    bean->max_rate_mbps = rateVal;

    bean->quic_obfs = ui->quic_obfs->isChecked();
    bean->use_tls = ui->use_tls->isChecked();
    bean->tls_desync = ui->tls_desync->isChecked();
    bean->insecure = ui->insecure->isChecked();
    bean->mux = ui->mux->isChecked();
    bean->mimic_hop = ui->mimic_hop->isChecked();
    bean->burst_smear = ui->burst_smear->isChecked();
    bean->send_hello = ui->send_hello->isChecked();

    return true;
}
