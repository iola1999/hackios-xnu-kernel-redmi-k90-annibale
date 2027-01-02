#!/usr/bin/env python3
"""Check that station power-save changes reach the ath12k link callback."""
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[2]
source = (root / "wifi/lx/src/lx_join.c").read_text()
core_src = (root / "wifi/lx/src/lx_80211.c").read_text()
a80211_src = (root / "xnu/files/bsd/dev/annibale/annibale_apple80211.c").read_text()
patch_0015 = (root / "wifi/lx/ath12k/patches/0015-fix-wcn7850-rx-decap-and-coalesce.patch").read_text()

assert "hw->conf.dynamic_ps_timeout = 200;" in core_src
assert "case 25:\n\t\treturn request->req_val != 0 ? EOPNOTSUPP : 0;" in a80211_src
assert "arg->idle_time = 25;" in patch_0015
assert "arg->dwell_time_passive = max_t(u32, dwell, 110);" in patch_0015

dispatch = source[source.index("static void\nbss_changed("):source.index("/* Everything a join has made")]
power = source[source.index("static int\nboundary_powersave("):source.index("static struct annibale_sta_ops boundary")]
set_body = a80211_src[a80211_src.index("static int\nset("):]
set_case25 = set_body[set_body.index("\tcase 25:"):set_body.index("\tcase 51:")]

model = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t u64;
enum { BSS_CHANGED_ASSOC = 1, BSS_CHANGED_IDLE = 2, BSS_CHANGED_PS = 4,
       BSS_CHANGED_ARP_FILTER = 8, BSS_CHANGED_SSID = 16, BSS_CHANGED_QOS = 32 };
struct vif { struct { bool ps; } cfg; int bss_conf; };
struct ops {
    void (*bss_info_changed)(int *, struct vif *, int *, u64);
    void (*vif_cfg_changed)(int *, struct vif *, u64);
    void (*link_info_changed)(int *, struct vif *, int *, u64);
};
struct lx_radio {
    int hw;
    struct { int mtx; } *wiphy;
    struct vif *vif;
    struct ops *ops;
    volatile bool joined;
};
static struct lx_radio *the_radio;
static void mutex_lock(int *m) { assert(!*m); *m = 1; }
static void mutex_unlock(int *m) { assert(*m); *m = 0; }

static unsigned transitions, associations;
static bool saving;
static void interface_changed(int *hw, struct vif *vif, u64 mask)
{
    if (mask & BSS_CHANGED_ASSOC)
        associations++;
}

static void link_changed(int *hw, struct vif *vif, int *info, u64 mask)
{
    assert(the_radio->wiphy->mtx && info == &vif->bss_conf);
    assert(!(mask & BSS_CHANGED_ASSOC));
    if (mask & BSS_CHANGED_PS) {
        saving = vif->cfg.ps;
        transitions++;
    }
}
"""

cases = r"""
struct apple80211req { int32_t req_type; uint32_t req_val; };
static int test_a80211_set_hostap(const struct apple80211req *request)
{
    switch (request->req_type) {
""" + set_case25 + r"""
    default:
        return ENOTSUP;
    }
}

int main(void)
{
    struct ops ops = { .vif_cfg_changed = interface_changed, .link_info_changed = link_changed };
    struct vif vif = {0};
    struct lx_radio radio = { .ops = &ops, .vif = &vif };
    typeof(*radio.wiphy) wiphy = {0};
    radio.wiphy = &wiphy;
    the_radio = &radio;
    /* on from the start, but told to the driver only once a network is joined */
    assert(power_save && boundary_powersave(true) == 0 && transitions == 0);
    radio.joined = true;
    station_power_save(&radio, power_save);
    assert(saving && transitions == 1);
    assert(boundary_powersave(true) == 0 && transitions == 1);
    assert(boundary_powersave(false) == 0);
    assert(!saving && transitions == 2);
    bss_changed(&radio, BSS_CHANGED_ASSOC | BSS_CHANGED_QOS);
    assert(associations == 1 && transitions == 2 && !wiphy.mtx);

    /* APPLE80211_IOC_HOST_AP_MODE (25): disabling (0) returns 0; enabling (!= 0) returns EOPNOTSUPP. */
    struct apple80211req off_req = { .req_type = 25, .req_val = 0 };
    struct apple80211req on_req = { .req_type = 25, .req_val = 1 };
    assert(test_a80211_set_hostap(&off_req) == 0);
    assert(test_a80211_set_hostap(&on_req) == EOPNOTSUPP);
}
"""

with tempfile.TemporaryDirectory() as td:
    binary = Path(td) / "powersave"
    subprocess.run(["cc", "-std=gnu17", "-Wall", "-Werror", "-x", "c", "-", "-o", binary],
                   input=model + dispatch + power + cases, text=True, check=True)
    subprocess.run([binary], check=True)
    print("Wi-Fi power save: on by default once joined; both transitions reached the link; association stayed on the interface")
