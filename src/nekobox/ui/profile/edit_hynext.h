#pragma once

#include <QWidget>
#include "profile_editor.h"
#include "ui_edit_hynext.h"

QT_BEGIN_NAMESPACE
namespace Ui {
    class EditHyNext;
}
QT_END_NAMESPACE

class EditHyNext : public QWidget, public ProfileEditor {
    Q_OBJECT

public:
    explicit EditHyNext(QWidget *parent = nullptr);

    ~EditHyNext() override;

    void onStart(std::shared_ptr<Configs::ProxyEntity> _ent) override;

    bool onEnd() override;

private:
    void applyPreset(int index);
    int detectPresetIndex() const;

    Ui::EditHyNext *ui;
    std::shared_ptr<Configs::ProxyEntity> ent;
    bool updatingPreset = false;
};
