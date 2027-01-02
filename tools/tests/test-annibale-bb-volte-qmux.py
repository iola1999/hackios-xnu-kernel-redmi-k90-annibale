#!/usr/bin/env python3
"""Host ASan+UBSan regression test for VoLTE/VoNR QMI forwarding through annibale_bb_qmux.h.

Verifies EurekaCallCommandDriver's three VoLTE NAS (0x03) requests (0x00a1, 0x00e2, 0x5562)
across shared-port transaction tracking (bbq_mux_track / bbq_mux_modem) and VOICE (0x09)
DIAL_CALL (0x0020) carrying optional VoLTE TLVs 0x60 and 0x61 across dedicated per-client
forwarding (bbq_host / bbq_modem), in both C11 and C++17.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "xnu/files/bsd/dev/annibale"

PROGRAM = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "annibale_bb_qmux.h"

static uint64_t find_server(void *ctx, uint32_t service, uint32_t *node, uint32_t *port) {
    (void)ctx;
    switch (service) {
    case 0x03: *node = 0; *port = 41; return 1; /* NAS */
    case 0x09: *node = 0; *port = 49; return 1; /* VOICE */
    default: return 0;
    }
}

static uint32_t ctl_get_client(uint8_t *f, uint8_t txn, uint8_t service) {
    const uint8_t tlv[4] = { 0x01, 1, 0, service };
    uint32_t n = BBQ_HDR + BBQ_CTL_HDR + sizeof(tlv);
    f[0] = 1; bbq_wr16(f + 1, n - 1); f[3] = 0; f[4] = 0; f[5] = 0;
    f[6] = 0; f[7] = txn; bbq_wr16(f + 8, BBQ_CTL_GET_CLIENT_ID); bbq_wr16(f + 10, sizeof(tlv));
    memcpy(f + 12, tlv, sizeof(tlv));
    return n;
}

static uint32_t build_qmi_req(uint8_t *f, uint8_t service, uint8_t cid, uint16_t txn,
    uint16_t msg, const uint8_t *tlvs, uint16_t tlen) {
    uint32_t n = BBQ_HDR + BBQ_SDU_HDR + tlen;
    f[0] = 1; bbq_wr16(f + 1, n - 1); f[3] = 0; f[4] = service; f[5] = cid;
    f[6] = BBQ_REQUEST; bbq_wr16(f + 7, txn); bbq_wr16(f + 9, msg); bbq_wr16(f + 11, tlen);
    if (tlen != 0) {
        memcpy(f + 13, tlvs, tlen);
    }
    return n;
}

static uint32_t build_modem_rsp(uint8_t *s, uint16_t txn, uint16_t msg,
    const uint8_t *extra, uint16_t extra_len) {
    const uint8_t ok[7] = { 0x02, 4, 0, 0, 0, 0, 0 };
    uint16_t tlen = (uint16_t)(sizeof(ok) + extra_len);
    s[0] = BBQ_RESPONSE; bbq_wr16(s + 1, txn); bbq_wr16(s + 3, msg); bbq_wr16(s + 5, tlen);
    memcpy(s + 7, ok, sizeof(ok));
    if (extra_len != 0) {
        memcpy(s + 7 + sizeof(ok), extra, extra_len);
    }
    return (uint32_t)(BBQ_SDU_HDR + tlen);
}

int main(void) {
    struct bbq_bridge b;
    uint8_t req[256], rsp[256], out[512];
    bbq_init(&b, find_server, NULL);
    assert(b.no_wds == 0);

    /* Open two concurrent NAS (0x03) clients and one VOICE (0x09) client. */
    struct bbq_result r = bbq_host(&b, 0, req, ctl_get_client(req, 1, 0x03), out, sizeof(out));
    assert(r.action == BBQ_REPLY && r.slot >= 0);
    int nas_a_slot = r.slot; uint8_t nas_a_cid = r.cid;
    uint64_t nas_a_gen = b.client[nas_a_slot].generation;

    r = bbq_host(&b, 1, req, ctl_get_client(req, 2, 0x03), out, sizeof(out));
    assert(r.action == BBQ_REPLY && r.slot >= 0);
    int nas_b_slot = r.slot; uint8_t nas_b_cid = r.cid;
    uint64_t nas_b_gen = b.client[nas_b_slot].generation;

    r = bbq_host(&b, 0, req, ctl_get_client(req, 3, 0x09), out, sizeof(out));
    assert(r.action == BBQ_REPLY && r.slot >= 0);
    int voice_slot = r.slot; uint8_t voice_cid = r.cid;

    /* 1. EurekaCallCommandDriver VoLTE NAS messages 0x00a1, 0x00e2, 0x5562 on shared NAS port. */
    const uint16_t nas_msgs[3] = { 0x00a1u, 0x00e2u, 0x5562u };
    const uint8_t nas_tlv[7] = { 0x10, 4, 0, 0x01, 0x00, 0x00, 0x00 };
    uint32_t tracked_a[3], tracked_b[3];

    for (unsigned i = 0; i < 3u; i++) {
        uint16_t client_txn = (uint16_t)(0x20u + i);
        uint32_t n = build_qmi_req(req, 0x03, nas_a_cid, client_txn, nas_msgs[i],
            nas_tlv, sizeof(nas_tlv));
        r = bbq_host(&b, 0, req, n, out, sizeof(out));
        assert(r.action == BBQ_FORWARD && !r.rewritten && r.slot == nas_a_slot);
        assert(r.port == 41u && r.message == nas_msgs[i] && r.len == n - BBQ_HDR);
        tracked_a[i] = bbq_mux_track(&b, (unsigned)nas_a_slot, nas_a_gen, client_txn);
        assert(tracked_a[i] != 0);

        n = build_qmi_req(req, 0x03, nas_b_cid, client_txn, nas_msgs[i],
            nas_tlv, sizeof(nas_tlv));
        r = bbq_host(&b, 1, req, n, out, sizeof(out));
        assert(r.action == BBQ_FORWARD && !r.rewritten && r.slot == nas_b_slot);
        tracked_b[i] = bbq_mux_track(&b, (unsigned)nas_b_slot, nas_b_gen, client_txn);
        assert(tracked_b[i] != 0 && tracked_b[i] != tracked_a[i]);
    }
    assert(b.mux[0].waiting == 6u);

    /* Deliver responses out of order and verify exact client routing and TLV preservation. */
    const uint8_t nas_extra[6] = { 0x11, 3, 0, 0xaa, 0xbb, 0xcc };
    for (unsigned idx = 3u; idx-- > 0u;) {
        unsigned next = 0;
        uint32_t rn = build_modem_rsp(rsp, (uint16_t)tracked_b[idx], nas_msgs[idx],
            nas_extra, sizeof(nas_extra));
        r = bbq_mux_modem(&b, 0, 0, 41u, rsp, rn, &next, out, sizeof(out));
        assert(r.action == BBQ_REPLY && r.slot == nas_b_slot && r.channel == 1u);
        assert(out[4] == 0x03 && out[5] == nas_b_cid);
        assert(bbq_rd16(out + BBQ_HDR + 1) == 0x20u + idx);
        assert(bbq_rd16(out + BBQ_HDR + 3) == nas_msgs[idx]);
        uint32_t got_len = 0;
        const uint8_t *v = bbq_tlv(out + BBQ_HDR + BBQ_SDU_HDR,
            bbq_rd16(out + BBQ_HDR + 5), 0x11, &got_len);
        assert(v != NULL && got_len == 3u && memcmp(v, nas_extra + 3, 3u) == 0);

        next = 0;
        rn = build_modem_rsp(rsp, (uint16_t)tracked_a[idx], nas_msgs[idx],
            nas_extra, sizeof(nas_extra));
        r = bbq_mux_modem(&b, 0, 0, 41u, rsp, rn, &next, out, sizeof(out));
        assert(r.action == BBQ_REPLY && r.slot == nas_a_slot && r.channel == 0u);
        assert(out[4] == 0x03 && out[5] == nas_a_cid);
        assert(bbq_rd16(out + BBQ_HDR + 1) == 0x20u + idx);
        assert(bbq_rd16(out + BBQ_HDR + 3) == nas_msgs[idx]);
    }
    assert(b.mux[0].waiting == 0u && b.mux[0].dropped == 0u);

    /* 2. VOICE (0x09) DIAL_CALL (0x0020) with mandatory number TLV 0x01 + optional TLVs 0x60 & 0x61. */
    assert(bbq_mux_index(0x09) < 0);
    const uint8_t dial_tlvs[] = {
        0x01, 5, 0, '1', '0', '0', '8', '6',
        0x60, 1, 0, 0x01,
        0x61, 4, 0, 0x02, 0x00, 0x00, 0x00,
    };
    uint32_t dn = build_qmi_req(req, 0x09, voice_cid, 0x0144u, 0x0020u,
        dial_tlvs, sizeof(dial_tlvs));
    r = bbq_host(&b, 0, req, dn, out, sizeof(out));
    assert(r.action == BBQ_FORWARD && !r.rewritten && r.slot == voice_slot);
    assert(r.service == 0x09 && r.port == 49u && r.message == 0x0020u);
    assert(r.len == dn - BBQ_HDR);
    /* Verify TLVs 0x01, 0x60, 0x61 remain untouched in the forwarded SDU. */
    uint32_t vlen = 0;
    const uint8_t *sdu = req + BBQ_HDR;
    assert(bbq_tlv(sdu + BBQ_SDU_HDR, bbq_rd16(sdu + 5), 0x01, &vlen) != NULL && vlen == 5u);
    assert(bbq_tlv(sdu + BBQ_SDU_HDR, bbq_rd16(sdu + 5), 0x60, &vlen) != NULL && vlen == 1u);
    assert(bbq_tlv(sdu + BBQ_SDU_HDR, bbq_rd16(sdu + 5), 0x61, &vlen) != NULL && vlen == 4u);

    const uint8_t call_id_tlv[4] = { 0x10, 1, 0, 0x01 };
    uint32_t vrn = build_modem_rsp(rsp, 0x0144u, 0x0020u, call_id_tlv, sizeof(call_id_tlv));
    r = bbq_modem(&b, (unsigned)voice_slot, 0, 49u, rsp, vrn, out, sizeof(out));
    assert(r.action == BBQ_REPLY && r.channel == 0u && out[4] == 0x09 && out[5] == voice_cid);
    assert(bbq_rd16(out + BBQ_HDR + 1) == 0x0144u && bbq_rd16(out + BBQ_HDR + 3) == 0x0020u);
    assert(bbq_tlv(out + BBQ_HDR + BBQ_SDU_HDR, bbq_rd16(out + BBQ_HDR + 5), 0x10, &vlen) != NULL && vlen == 1u);
    assert(b.dropped == 0u);

    puts("PASS: VoLTE NAS (0x00a1/0x00e2/0x5562) and VOICE 0x0020 QMUX forwarding");
    return 0;
}
'''


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="bb-volte-qmux-") as tmp:
        for compiler, std, name in (("cc", "-std=c11", "t.c"), ("c++", "-std=c++17", "t.cpp")):
            src = Path(tmp) / name
            exe = Path(tmp) / (name + ".out")
            src.write_text(PROGRAM)
            subprocess.run(
                [compiler, std, "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                 "-fsanitize=address,undefined", "-I", str(DEV), str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
