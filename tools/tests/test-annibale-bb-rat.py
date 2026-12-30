#!/usr/bin/env python3
"""Host regression and mutation test for GH #7 NAS 4G/5G switch policy in AnnibaleBasebandPolicy.inc.

Exercises:
- K90 MPSS baseline 0x005c / 0x001c mode_pref (no unsupported CDMA/TD-SCDMA bits)
- 4G omits TLV 0x2e (len=16, tlen=9) while 5G sends TLV 0x2e=0 (len=23, tlen=16)
- Snooping MPSS 0x34 GET_SYSTEM_SELECTION_PREFERENCE mode_pref (ignoring errors and NR-only masks)
- Re-applying 4G once on fresh registration (reg=1) when requested at boot before SIM activation
- Avoiding duplicate 4G sends when toggled live while already registered
- Immediate annibale_modem_kick() wakeup and annibale_bb_pending() reporting for policy work
- Secondary NAS binding, pending preference changes, rejection, EAGAIN and MPSS reset
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "xnu/files/bsd/dev/annibale"
SYS = ROOT / "xnu/files/bsd/sys"
IOKIT = ROOT / "xnu/files/iokit/Kernel"

STUBS = r'''
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
extern "C" {
#include "annibale_qrtr.h"
}
#include "annibale_bb_board.h"
#include "annibale_bb_qmux.h"
#include "annibale_bb_activation.h"
#include "annibale_bb_sahara.h"
using IOReturn = int;
using io_user_reference_t = uint64_t;
using OSAsyncReference64 = io_user_reference_t[8];
using thread_call_t = void *;
struct IOMemoryDescriptor;
struct IOLock { int unused; };
static bool locked;
static void IOLockLock(IOLock *) { assert(!locked); locked = true; }
static void IOLockUnlock(IOLock *) { assert(locked); locked = false; }
static void IOLockWakeup(IOLock *, void *, bool) { assert(locked); }
static void thread_call_enter(thread_call_t) { assert(locked); }
static void *IOMallocData(size_t n) { return malloc(n); }
static void IOFreeData(void *p, size_t) { free(p); }
static std::string logged;
static void IOLog(const char *format, ...) {
    char line[512];
    va_list ap;
    va_start(ap, format);
    vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    logged += line;
}
static uint32_t bb_exec_stage;
constexpr uint32_t kSecondScale = 1000000000u;
static uint64_t now_abs = 1000000000u;
static uint64_t mach_absolute_time() { return now_abs; }
static void absolutetime_to_nanoseconds(uint64_t abs, uint64_t *ns) { *ns = abs; }
static void clock_interval_to_deadline(uint32_t interval, uint32_t scale, uint64_t *deadline) {
    *deadline = now_abs + (uint64_t)interval * scale;
}
struct annibale_qrtr_port { annibale_qrtr_receive_t receive; void *context; bool open; };
static annibale_qrtr_port ports[64];
static unsigned opens, closes, sends, kicks;
static int send_error;
struct sent_t { annibale_qrtr_port *port; uint32_t node, to, len; uint8_t data[96]; };
static sent_t sent[256];
static annibale_qrtr_port *fake_open(annibale_qrtr_receive_t receive, annibale_qrtr_server_t, void *context) {
    assert(!locked && opens < 64);
    ports[opens] = { receive, context, true };
    return &ports[opens++];
}
static int fake_send(annibale_qrtr_port *port, uint32_t node, uint32_t to, const void *data, size_t length) {
    assert(!locked && port->open && length <= sizeof(sent[0].data) && sends < 256);
    if (send_error != 0) return send_error;
    sent[sends].port = port; sent[sends].node = node; sent[sends].to = to; sent[sends].len = (uint32_t)length;
    memcpy(sent[sends++].data, data, length);
    return 0;
}
static int fake_lookup(annibale_qrtr_port *, uint32_t, uint32_t, uint32_t) { return 0; }
static void fake_close(annibale_qrtr_port *port) { assert(!locked && port->open); port->open = false; ++closes; }
extern "C" const struct annibale_qrtr_ops annibale_qrtr = { fake_open, fake_send, fake_lookup, fake_close };
static uint64_t nas_generation = 1;
extern "C" uint64_t annibale_qrtr_mpss_server_find(uint32_t service, uint32_t *node, uint32_t *port) {
    if (service == BBQ_SERVICE_NAS) { *node = 0; *port = 41; return nas_generation; }
    return 0;
}
extern "C" void annibale_modem_kick(void) { kicks++; }
extern "C" void annibale_pds_set_wanted(int, uint32_t) {}
extern "C" void annibale_ipa_configure_pdp(uint8_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) {}
extern "C" void annibale_ipa_set_pdp_family_up(uint8_t, uint8_t, bool, uint32_t) {}
extern "C" bool annibale_qmi_wds_parse_runtime(const uint8_t *, size_t, uint32_t *, uint32_t *, uint32_t *,
    uint32_t *, uint32_t *, uint32_t *) { return false; }
extern "C" bool annibale_ipa_data_ready(void) { return true; }
'''

CASES = r'''
static IOLock lock_object;

static uint32_t ctl_get_client(uint8_t *f, uint8_t svc) {
    uint8_t t[4] = { 0x01, 1, 0, svc };
    uint32_t n = BBQ_HDR + BBQ_CTL_HDR + sizeof(t);
    f[0] = 1; bbq_wr16(f + 1, n - 1); f[3] = 0; f[4] = 0; f[5] = 0;
    f[6] = 0; f[7] = 1; bbq_wr16(f + 8, BBQ_CTL_GET_CLIENT_ID); bbq_wr16(f + 10, sizeof(t));
    memcpy(f + 12, t, sizeof(t));
    return n;
}
static void host_send(uint32_t ch, const uint8_t *f, uint32_t n) {
    IOLockLock(bb_lock);
    bb_host_qmux(ch == 0 ? BBB_QMUX1 : BBB_QMUX2, f, n);
    IOLockUnlock(bb_lock);
}
static uint32_t drain_ch(uint32_t ch) {
    uint32_t c = 0;
    IOLockLock(bb_lock);
    uint32_t idx = ch == 0 ? BBB_QMUX1 : BBB_QMUX2;
    while (bb_ch[idx].count != 0) {
        bb_frame f = bb_pop(idx);
        IOFreeData(f.data, f.len);
        c++;
    }
    IOLockUnlock(bb_lock);
    return c;
}
static uint8_t open_nas(uint32_t ch) {
    uint8_t f[32];
    host_send(ch, f, ctl_get_client(f, BBQ_SERVICE_NAS));
    IOLockLock(bb_lock);
    bb_frame rsp = bb_pop(ch == 0 ? BBB_QMUX1 : BBB_QMUX2);
    uint8_t cid = rsp.data[23];
    IOFreeData(rsp.data, rsp.len);
    IOLockUnlock(bb_lock);
    return cid;
}
static void send_bind_sub(uint32_t ch, uint8_t cid, uint16_t txn, uint8_t sub) {
    uint8_t q[BBQ_HDR + BBQ_SDU_HDR + 4] = {
        1, BBQ_HDR + BBQ_SDU_HDR + 3, 0, 0, BBQ_SERVICE_NAS, cid,
        BBQ_REQUEST, (uint8_t)txn, (uint8_t)(txn >> 8), 0x45, 0, 4, 0,
        0x01, 1, 0, sub,
    };
    host_send(ch, q, sizeof(q));
}
static void send_apple_5g(uint32_t ch, uint8_t cid, uint16_t txn, uint8_t enable_nr) {
    uint8_t q[BBQ_HDR + BBQ_SDU_HDR + 8] = {
        1, BBQ_HDR + BBQ_SDU_HDR + 7, 0, 0, BBQ_SERVICE_NAS, cid,
        BBQ_REQUEST, (uint8_t)txn, (uint8_t)(txn >> 8), 0x33, 0, 8, 0,
        0xa5, 1, 0, enable_nr, 0xa4, 1, 0, 0,
    };
    host_send(ch, q, sizeof(q));
}
static void send_get_pref(uint32_t ch, uint8_t cid, uint16_t txn) {
    uint8_t q[BBQ_HDR + BBQ_SDU_HDR] = {
        1, BBQ_HDR + BBQ_SDU_HDR - 1, 0, 0, BBQ_SERVICE_NAS, cid,
        BBQ_REQUEST, (uint8_t)txn, (uint8_t)(txn >> 8), 0x34, 0, 0, 0,
    };
    host_send(ch, q, sizeof(q));
}
static void deliver_serving(annibale_qrtr_port *port, uint8_t reg, uint8_t rat) {
    uint8_t s[BBQ_SDU_HDR + 9] = {
        BBQ_INDICATION, 0, 0, 0x24, 0, 9, 0,
        0x01, 6, 0, reg, 1, 1, 1, 1, rat,
    };
    port->receive(port->context, 0, 41, s, sizeof(s));
}
static void deliver_0x34_rsp(annibale_qrtr_port *port, uint16_t txn, uint16_t err, uint16_t mode_mask) {
    uint8_t s[BBQ_SDU_HDR + 12] = {
        BBQ_RESPONSE, (uint8_t)txn, (uint8_t)(txn >> 8), 0x34, 0, 12, 0,
        0x02, 4, 0, (uint8_t)(err != 0), 0, (uint8_t)err, (uint8_t)(err >> 8),
        0x11, 2, 0, (uint8_t)mode_mask, (uint8_t)(mode_mask >> 8),
    };
    port->receive(port->context, 0, 41, s, sizeof(s));
}
static void bind_reply(annibale_qrtr_port *port, uint8_t result, uint8_t error,
                       uint8_t txn = BB_USAGE_TXN_BIND, uint32_t node = 0, uint32_t from = 41) {
    uint8_t s[] = { BBQ_RESPONSE, txn, 0, 0x45, 0, 7, 0, 0x02, 4, 0, result, 0, error, 0 };
    assert(port->open);
    port->receive(port->context, node, from, s, sizeof(s));
}

int main(void) {
    bb_lock = &lock_object;
    bb_published = 1;
    bbq_init(&bb_qmux, bb_find_server, NULL);
    uint8_t sub0 = open_nas(0);
    uint8_t sub1 = open_nas(1);

    /* Open sub 0 and sub 1 shared NAS ports. */
    send_bind_sub(0, sub0, 1, 0);
    send_bind_sub(1, sub1, 2, 1);
    annibale_bb_poll();
    assert(sends == 2);
    annibale_qrtr_port *mux0 = sent[0].port;
    annibale_qrtr_port *mux1 = sent[1].port;
    assert(mux0 != mux1 && annibale_bb_pending() == 0);

    /* 1. Boot-time 4G (before registration): kicks worker immediately, sets pending=1, omits TLV 0x2e, uses 0x001c. */
    unsigned k0 = kicks;
    send_apple_5g(0, sub0, 10, 0);
    assert(drain_ch(0) == 1 && kicks == k0 + 1 && annibale_bb_pending() == 1);
    annibale_bb_poll();
    assert(annibale_bb_pending() == 0 && sends == 3);
    assert(sent[2].len == BBQ_SDU_HDR + 9 && bbq_rd16(sent[2].data + 5) == 9u);
    assert(sent[2].data[7] == 0x11 && bbq_rd16(sent[2].data + 10) == 0x001cu);
    assert(sent[2].data[12] == 0x17 && sent[2].data[15] == 0u);

    /* 2. Registration arrives after boot-time 4G (k38 scenario): re-applies 4G once with kick & pending=1. */
    k0 = kicks;
    deliver_serving(mux0, 1, 12);
    assert(drain_ch(0) == 1 && kicks == k0 + 1 && annibale_bb_pending() == 1);
    annibale_bb_poll();
    assert(sends == 4 && sent[3].len == BBQ_SDU_HDR + 9 && bbq_rd16(sent[3].data + 10) == 0x001cu);
    /* Repeated reg=1 indication must not re-send. */
    deliver_serving(mux0, 1, 8);
    assert(drain_ch(0) == 1 && annibale_bb_pending() == 0);
    annibale_bb_poll();
    assert(sends == 4);
    /* Detach -> re-register re-applies 4G once again. */
    deliver_serving(mux0, 0, 0);
    assert(drain_ch(0) == 1 && annibale_bb_pending() == 0);
    deliver_serving(mux0, 1, 12);
    assert(drain_ch(0) == 1 && annibale_bb_pending() == 1);
    annibale_bb_poll();
    assert(sends == 5 && bbq_rd16(sent[4].data + 10) == 0x001cu);

    /* 3. Snoop 0x34 response: error and NR-only masks ignored; valid 0x0054 preserved across 5G/4G toggles. */
    send_get_pref(0, sub0, 20);
    annibale_bb_poll();
    assert(sends == 6);
    uint16_t mtxn = (uint16_t)bbq_rd16(sent[5].data + 1);
    deliver_0x34_rsp(mux0, mtxn, 0x0030u, 0x0050u); /* error: ignored */
    assert(drain_ch(0) == 1 && bb_rat[0].base_mode == 0u);
    send_get_pref(0, sub0, 21);
    annibale_bb_poll();
    mtxn = (uint16_t)bbq_rd16(sent[6].data + 1);
    deliver_0x34_rsp(mux0, mtxn, 0u, 0x0040u); /* NR-only: ignored (never yields mode_pref=0) */
    assert(drain_ch(0) == 1 && bb_rat[0].base_mode == 0u);
    send_get_pref(0, sub0, 22);
    annibale_bb_poll();
    mtxn = (uint16_t)bbq_rd16(sent[7].data + 1);
    deliver_0x34_rsp(mux0, mtxn, 0u, 0x0054u); /* GSM | LTE | NR5G */
    assert(drain_ch(0) == 1 && bb_rat[0].base_mode == 0x0054u);

    /* Re-enable 5G: sends 0x0054 + TLV 0x2e = 0 (len=23). */
    send_apple_5g(0, sub0, 23, 1);
    assert(drain_ch(0) == 1 && annibale_bb_pending() == 1);
    annibale_bb_poll();
    assert(sends == 9 && sent[8].len == BBQ_SDU_HDR + 16 && bbq_rd16(sent[8].data + 5) == 16u);
    assert(bbq_rd16(sent[8].data + 10) == 0x0054u && sent[8].data[16] == 0x2eu && bbq_rd32(sent[8].data + 19) == 0u);

    /* 4. Live 5G -> 4G toggle while already registered (reg=1): uses 0x0014 and does not double-send on reg=1 ind. */
    send_apple_5g(0, sub0, 24, 0);
    assert(drain_ch(0) == 1 && annibale_bb_pending() == 1);
    annibale_bb_poll();
    assert(sends == 10 && sent[9].len == BBQ_SDU_HDR + 9 && bbq_rd16(sent[9].data + 10) == 0x0014u);
    deliver_serving(mux0, 1, 8);
    assert(drain_ch(0) == 1 && annibale_bb_pending() == 0);
    annibale_bb_poll();
    assert(sends == 10);

    /* 5. Queue both secondary preferences behind one bind and let the worker sleep while waiting. */
    bb_usage_arg = 2;
    send_error = EAGAIN;
    deliver_serving(mux1, 1, 12);
    send_apple_5g(1, sub1, 30, 0);
    assert(drain_ch(1) == 2 && annibale_bb_pending() == 1);
    annibale_bb_poll();
    assert(sends == 10 && annibale_bb_pending() == 1);
    send_error = 0;
    annibale_bb_poll();
    assert(sends == 11 && bbq_rd16(sent[10].data + 3) == 0x45u && sent[10].data[10] == 1);
    auto *first = sent[10].port;
    bind_reply(first, 0, 0, 7);
    bind_reply(first, 0, 0, BB_USAGE_TXN_BIND, 1);
    bind_reply(first, 0, 0, BB_USAGE_TXN_BIND, 0, 42);
    bind_reply(first, 1, 0);
    assert(!annibale_bb_pending());
    annibale_bb_poll();
    assert(sends == 11);
    bind_reply(first, 1, 3);
    annibale_bb_poll();
    assert(sends == 11 && !first->open && !annibale_bb_pending());

    /* 6. Retry an unchanged user choice on a new client. A lost reply must not hold that client forever. */
    send_apple_5g(1, sub1, 31, 0);
    assert(drain_ch(1) == 1);
    annibale_bb_poll();
    assert(sends == 12 && sent[11].port != first && bbq_rd16(sent[11].data + 3) == 0x45u);
    now_abs += BB_ANSWER_SECONDS * (uint64_t)kSecondScale;
    annibale_bb_poll();
    assert(sends == 12 && !sent[11].port->open && !annibale_bb_pending());
    drain_ch(0);
    drain_ch(1);

    /* 7. A setting changed while binding supersedes the queued mode. EAGAIN must retain both writes. */
    deliver_serving(mux1, 0, 0);
    deliver_serving(mux1, 1, 12);
    assert(drain_ch(1) == 2);
    annibale_bb_poll();
    assert(sends == 13 && bbq_rd16(sent[12].data + 3) == 0x45u);
    auto *bound = sent[12].port;
    send_apple_5g(1, sub1, 32, 1);
    assert(drain_ch(1) == 1 && !annibale_bb_pending());
    annibale_bb_poll();
    assert(sends == 13);
    bind_reply(bound, 0, 0);
    assert(annibale_bb_pending());
    send_error = EAGAIN;
    annibale_bb_poll();
    assert(sends == 13 && annibale_bb_pending());
    send_error = 0;
    annibale_bb_poll();
    assert(sends == 15 && !annibale_bb_pending());
    assert(sent[13].port == bound && bbq_rd16(sent[13].data + 3) == 0x33u && sent[13].data[11] == 0x21);
    assert(sent[14].port == bound && bbq_rd16(sent[14].data + 3) == 0x33u && bbq_rd16(sent[14].data + 10) == 0x005cu);

    /* An I/O failure waits for a fresh user request, even if it selects the same mode. */
    send_error = EIO;
    send_apple_5g(1, sub1, 33, 0);
    assert(drain_ch(1) == 1);
    annibale_bb_poll();
    assert(!annibale_bb_pending() && sends == 15);
    send_error = 0;
    annibale_bb_poll();
    assert(sends == 15);
    send_apple_5g(1, sub1, 34, 0);
    assert(drain_ch(1) == 1 && annibale_bb_pending());
    annibale_bb_poll();
    assert(sends == 16 && sent[15].port == bound && bbq_rd16(sent[15].data + 10) == 0x001cu);

    /* Neither subscription can send across withdrawal and reuse of the same NAS port number. */
    send_apple_5g(1, sub1, 35, 1);
    send_apple_5g(0, sub0, 36, 1);
    assert(drain_ch(1) == 1 && drain_ch(0) == 1 && bb_rat[0].want && bb_rat[1].want);
    nas_generation++;
    annibale_bb_poll();
    annibale_bb_poll();
    assert(sends == 16 && !bound->open && !annibale_bb_pending());
    annibale_bb_modem_reset();
    annibale_bb_poll();
    drain_ch(0);
    drain_ch(1);
    sub1 = open_nas(1);
    send_bind_sub(1, sub1, 37, 1);
    send_apple_5g(1, sub1, 38, 0);
    annibale_bb_poll();
    assert(sends == 18 && bbq_rd16(sent[17].data + 3) == 0x45u);
    annibale_bb_modem_reset();
    bind_reply(sent[17].port, 0, 0);
    annibale_bb_poll();
    assert(sends == 18 && !sent[17].port->open && !annibale_bb_pending());

    puts("bb rat policy: PASS");
    return 0;
}
'''

FLAGS = ["-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-fsanitize=address,undefined"]

MUTATIONS = (
    ("4g-keeps-0x2e", "uint32_t mlen = rat_off ? (BBQ_SDU_HDR + 9u) : (BBQ_SDU_HDR + 16u);",
     "uint32_t mlen = BBQ_SDU_HDR + 16u;"),
    ("drop-0x34-snoop", "bb_nas_observe_pref(bbq_mux_sub(m), sdu, (uint32_t)length);", ";"),
    ("drop-reg-reapply", "if (bb_rat[sub].off && !bb_rat[sub].reg_applied) {", "if (false && !bb_rat[sub].reg_applied) {"),
    ("drop-policy-pending", "|| bb_policy_pending();", ";"),
    ("drop-a5-kick", "\t\t\tannibale_modem_kick();\n\t\t}\n\t\tapple =", "\t\t}\n\t\tapple ="),
    ("drop-usage-eagain", "if (uerr == EAGAIN) {", "if (false && uerr == EAGAIN) {"),
    ("accept-rejected-bind", "result == 0 && err == 0 && mach_absolute_time() < u.bind_due", "true"),
    ("spin-on-bind", "!u.bind_due && (u.want || bb_rat[sub].want)", "(u.want || bb_rat[sub].want)"),
    ("reuse-old-server", "bb_find_server(NULL, BBQ_SERVICE_NAS, &current_node, &current_port) != u.server",
     "bb_find_server(NULL, BBQ_SERVICE_NAS, &current_node, &current_port) == 0"),
)


def excerpt(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def run_build(tmp, bridge, quiet=False):
    clients = (IOKIT / "AnnibaleBasebandClients.inc").read_text()
    kernel = "\n".join((
        STUBS,
        Path(__file__).with_name("annibale-bb-startup.inc").read_text(),
        excerpt(bridge, "#define BB_FRAME_MAX", "namespace {"),
        excerpt(bridge, "namespace {", "static IOLock *bb_lock;"),
        excerpt(bridge, "static IOLock *bb_lock;", "#define BB_TRACE_BUDGET"),
        excerpt(bridge, "#define BB_TRACE_BUDGET", "/* The sahara device side"),
        (IOKIT / "AnnibaleBasebandWds.inc").read_text(),
        excerpt(bridge, "/* ------------------------------------------------------------------ the modem side",
                "/* ------------------------------------------------------------------ asynchronous completions"),
        clients[clients.index("static void\nbb_qmux_poll(void)"):],
        CASES,
    ))
    src, exe = Path(tmp) / "rat.cpp", Path(tmp) / "rat"
    src.write_text(kernel)
    subprocess.run(["c++", "-std=c++17", *FLAGS, "-Wno-unused-variable", "-Wno-unused-const-variable",
                    "-I", str(DEV), "-I", str(SYS), str(src), "-o", str(exe)], check=True)
    res = subprocess.run([str(exe)], capture_output=True, text=True)
    if not quiet:
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
    return res.returncode == 0


def main():
    bridge = (IOKIT / "AnnibaleBaseband.cpp").read_text().replace(
        '#include "AnnibaleBasebandPolicy.inc"\n', (IOKIT / "AnnibaleBasebandPolicy.inc").read_text())
    bridge = bridge.replace(
        '#include "AnnibaleBasebandPds.inc"\n', (IOKIT / "AnnibaleBasebandPds.inc").read_text())
    bridge = bridge.replace('#include "AnnibaleBasebandRadio.inc"\n', (IOKIT / "AnnibaleBasebandRadio.inc").read_text())
    with tempfile.TemporaryDirectory() as tmp:
        if not run_build(tmp, bridge):
            sys.exit("bb rat policy: FAILED")
        if "--mutations" in sys.argv:
            for label, old, new in MUTATIONS:
                assert bridge.count(old) == 1, f"{label}: target not found once"
                assert not run_build(tmp, bridge.replace(old, new), quiet=True), f"mutation not rejected: {label}"
            print(f"bb rat policy: all {len(MUTATIONS)} mutations rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
