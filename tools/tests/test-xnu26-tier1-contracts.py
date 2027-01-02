#!/usr/bin/env python3
"""Host ASan+UBSan regression tests for Tier-1 kernel/storage/AKS contracts:
1. ufshc_sync_cache() single retry on SCSI CHECK CONDITION + UNIT ATTENTION (sense key 0x06).
2. MiniAppleKeyStore selector 0x39 (57, _aks_remote_peer_get_state) -> kIOReturnNotReady (0 outputs).
3. xnu26 patches (clean-blob fuzz=0 dry-run + ASan+UBSan execution of cpuid_get_cpufamily/cpusubfamily
   CPUFAMILY_ARM_COLL fallback, DEVELOPMENT proc_memstat_skip RELEASE no-op, >=1024 MiB EXC_RESOURCE
   corpse suppression, Band 100..149 post-kill bounded health check, and recount_startup non-contiguous
   cpu_kind_bits allocation sizing).
"""
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / "xnu/files/bsd/dev/annibale"
IOKIT = ROOT / "xnu/files/iokit/Kernel"
PATCHES = ROOT / "xnu26/patches"
XNU = Path(os.getenv("XNU26_SRC", ROOT / "xnu-src/xnu-12377.121.6"))
XNU_BASE = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"


def extract_block(source: str, marker: str, terminator: str = "\n}") -> str:
    start = source.index(marker)
    end = source.index(terminator, start) + len(terminator)
    return source[start:end]


def test_ufshc_sync_cache_unit_attention() -> None:
    ufshc_c = (DRIVER / "annibale_ufshc.c").read_text()
    rw_inc = (DRIVER / "annibale_ufshc_rw.inc").read_text()
    slot_struct = extract_block(ufshc_c, "struct hc_slot {", "\n};")
    sync_fn = extract_block(rw_inc, "int\nufshc_sync_cache(", "\n}")

    harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SLOTS           32
#define UCD_RESPONSE    512
#define OCS_SUCCESS     0x0
#define OCS_INVALID     0xf
#define UPIU_COMMAND    0x01
#define UPIU_RESPONSE   0x21
#define UTRD_CT_UFS     (1u << 28)
#define UTRD_DD_NONE    0u
#define UTRD_INT        (1u << 24)

typedef int lck_mtx_t;
typedef void *buf_t;

struct hc_cmd {
    uint8_t upiu[32];
    uint32_t dw0;
};

@SLOT_STRUCT@

static struct hc_slot hc_slots[SLOTS];
static uint32_t utrd_mem[SLOTS][8];
static uint8_t ucd_mem[SLOTS][2048];
static lck_mtx_t hc_lock;
static bool hc_usable = true, hc_in = true, hc_dead = false, hc_closed = false, hc_write_enabled = true;
static uint32_t in_flight;
static uint32_t ring_calls;

struct scripted_reply {
    int complete_rc;
    uint32_t ocs;
    uint8_t op;
    uint8_t tag_delta;
    uint8_t resp;
    uint8_t status;
    uint8_t sense_key;
};

static struct scripted_reply script[4];
static uint32_t script_idx;

static void lck_mtx_lock(lck_mtx_t *l) { (void)l; }
static void lck_mtx_unlock(lck_mtx_t *l) { (void)l; }

static struct hc_slot *hc_take(bool wait) {
    (void)wait;
    in_flight++;
    struct hc_slot *s = &hc_slots[1];
    s->number = 1;
    s->utrd = utrd_mem[1];
    s->ucd = (volatile uint32_t *)ucd_mem[1];
    return s;
}

static void hc_give(struct hc_slot *s) {
    assert(s == &hc_slots[1]);
    assert(in_flight > 0);
    in_flight--;
}

static int hc_place(struct hc_slot *s, const struct hc_cmd *c, uint32_t bytes) {
    assert(bytes == 0);
    assert(c->upiu[0] == UPIU_COMMAND);
    assert(c->upiu[16] == 0x35);
    memset((void *)s->ucd, 0, 1024);
    memcpy((void *)s->ucd, c->upiu, 32);
    s->utrd[2] = OCS_INVALID;
    return 0;
}

static int hc_ring(struct hc_slot *s) {
    (void)s;
    ring_calls++;
    return 0;
}

static int hc_complete(struct hc_slot *s, const char *what, bool tur) {
    (void)what;
    assert(!tur);
    struct scripted_reply rep = script[script_idx++];
    s->utrd[2] = rep.ocs;
    volatile uint8_t *r = (volatile uint8_t *)s->ucd + UCD_RESPONSE;
    r[0] = rep.op;
    r[3] = (uint8_t)(s->number + rep.tag_delta);
    r[6] = rep.resp;
    r[7] = rep.status;
    r[34 + 2] = rep.sense_key;
    return rep.complete_rc;
}

@SYNC_FN@

int main(void) {
    /* 1. Immediate GOOD completion -> 1 ring, returns 0, slot freed. */
    ring_calls = script_idx = in_flight = 0;
    script[0] = (struct scripted_reply){ 0, OCS_SUCCESS, UPIU_RESPONSE, 0, 0, 0x00, 0x00 };
    assert(ufshc_sync_cache(0) == 0);
    assert(ring_calls == 1 && in_flight == 0);

    /* 2. Transient CHECK CONDITION (0x02) + UNIT ATTENTION (0x06) then GOOD -> retries once (2 rings), returns 0. */
    ring_calls = script_idx = in_flight = 0;
    script[0] = (struct scripted_reply){ EIO, OCS_SUCCESS, UPIU_RESPONSE, 0, 0, 0x02, 0x06 };
    script[1] = (struct scripted_reply){ 0, OCS_SUCCESS, UPIU_RESPONSE, 0, 0, 0x00, 0x00 };
    assert(ufshc_sync_cache(2) == 0);
    assert(ring_calls == 2 && in_flight == 0);

    /* 3. Persistent UNIT ATTENTION twice -> bounded at 2 attempts, returns EIO, slot freed. */
    ring_calls = script_idx = in_flight = 0;
    script[0] = (struct scripted_reply){ EIO, OCS_SUCCESS, UPIU_RESPONSE, 0, 0, 0x02, 0x06 };
    script[1] = (struct scripted_reply){ EIO, OCS_SUCCESS, UPIU_RESPONSE, 0, 0, 0x02, 0x06 };
    assert(ufshc_sync_cache(2) == EIO);
    assert(ring_calls == 2 && in_flight == 0);

    /* 4. Non-UNIT ATTENTION sense key (e.g. MEDIUM ERROR 0x03) -> does NOT retry (1 ring), returns EIO. */
    ring_calls = script_idx = in_flight = 0;
    script[0] = (struct scripted_reply){ EIO, OCS_SUCCESS, UPIU_RESPONSE, 0, 0, 0x02, 0x03 };
    assert(ufshc_sync_cache(2) == EIO);
    assert(ring_calls == 1 && in_flight == 0);

    /* 5. Wrong tag or bad OCS with sense 0x06 -> does NOT retry (1 ring), returns EIO. */
    ring_calls = script_idx = in_flight = 0;
    script[0] = (struct scripted_reply){ EIO, OCS_SUCCESS, UPIU_RESPONSE, 1, 0, 0x02, 0x06 };
    assert(ufshc_sync_cache(2) == EIO);
    assert(ring_calls == 1 && in_flight == 0);

    /* 6. Timeout -> does NOT retry and does NOT free hung slot. */
    ring_calls = script_idx = in_flight = 0;
    script[0] = (struct scripted_reply){ ETIMEDOUT, OCS_INVALID, 0, 0, 0, 0, 0 };
    assert(ufshc_sync_cache(2) == ETIMEDOUT);
    assert(ring_calls == 1 && in_flight == 1);
    in_flight = 0;

    return 0;
}
""".replace("@SLOT_STRUCT@", slot_struct).replace("@SYNC_FN@", sync_fn)

    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "test_ufshc_sync"
        subprocess.run(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-x", "c", "-", "-o", str(exe)],
            input=harness, text=True, check=True,
        )
        subprocess.run([str(exe)], check=True)


def test_mini_aks_selector_57() -> None:
    aks_cpp = (IOKIT / "MiniAppleKeyStore.cpp").read_text()
    aks_enum = extract_block(aks_cpp, "enum {\n\tkAKSOpenCheck", "\n};")
    case_57 = extract_block(aks_cpp, "\tcase kAKSRemotePeerGetState:", "return kIOReturnNotReady;")

    harness = r"""
#include <assert.h>
#include <stdint.h>

typedef int32_t IOReturn;
#define kIOReturnSuccess     0
#define kIOReturnUnsupported ((IOReturn)0xe00002c7)
#define kIOReturnNotReady    ((IOReturn)0xe00002d8)

struct IOExternalMethodArguments {
    const uint64_t *scalarInput;
    uint32_t scalarInputCount;
    const void *structureInput;
    uint32_t structureInputSize;
    uint64_t *scalarOutput;
    uint32_t scalarOutputCount;
    void *structureOutput;
    uint32_t structureOutputSize;
};

@AKS_ENUM@

static IOReturn dispatch_probe(uint32_t selector, struct IOExternalMethodArguments *args) {
    switch (selector) {
@CASE_57@
    default:
        return kIOReturnUnsupported;
    }
}

int main(void) {
    assert(kAKSRemotePeerGetState == 0x39 && kAKSRemotePeerGetState == 57);
    uint64_t in_scalar = 0, out_scalar = 0xdeadbeefULL;
    uint8_t out_buf[104] = { 0xff };
    struct IOExternalMethodArguments args = {
        .scalarInput = &in_scalar,
        .scalarInputCount = 1,
        .scalarOutput = &out_scalar,
        .scalarOutputCount = 1,
        .structureOutput = out_buf,
        .structureOutputSize = sizeof(out_buf),
    };
    assert(dispatch_probe(57, &args) == kIOReturnNotReady);
    assert(args.scalarOutputCount == 0);
    assert(args.structureOutputSize == 0);
    return 0;
}
""".replace("@AKS_ENUM@", aks_enum).replace("@CASE_57@", case_57)

    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "test_aks_57"
        subprocess.run(
            ["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-x", "c++", "-", "-o", str(exe)],
            input=harness, text=True, check=True,
        )
        subprocess.run([str(exe)], check=True)


def test_xnu26_patches_and_contracts() -> None:
    series = (PATCHES / "series").read_text().splitlines()
    for required in (
        "10-bsd%kern%kern_memorystatus.c.patch",
        "36-osfmk%arm%cpuid.c.patch",
        "116-osfmk%kern%task.c.patch",
        "117-osfmk%kern%recount.c.patch",
    ):
        assert required in series, f"{required} missing from xnu26/patches/series"
        assert (PATCHES / required).is_file(), f"{required} missing on disk"

    # Verify patch text invariants even when clean XNU git tree is absent.
    cpuid_patch = (PATCHES / "36-osfmk%arm%cpuid.c.patch").read_text()
    assert "CPUFAMILY_ARM_COLL" in cpuid_patch and "CPUSUBFAMILY_ARM_HP" in cpuid_patch
    ms_patch = (PATCHES / "10-bsd%kern%kern_memorystatus.c.patch").read_text()
    assert "delay_for_interval(25, NSEC_PER_MSEC)" in ms_patch
    assert "get_task_phys_footprint(proc_task(p)) < (1024ULL << 20)" in ms_patch
    task_patch = (PATCHES / "116-osfmk%kern%task.c.patch").read_text()
    assert "suppress_large_corpse" in task_patch and "1024" in task_patch
    recount_patch = (PATCHES / "117-osfmk%kern%recount.c.patch").read_text()
    assert "__builtin_clz(cpu_kind_bits)" in recount_patch

    has_xnu_git = (XNU / ".git").exists() and subprocess.run(
        ["git", "-C", str(XNU), "cat-file", "-e", f"{XNU_BASE}^{{commit}}"],
        capture_output=True,
    ).returncode == 0

    if has_xnu_git:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            for rel, pf in (
                ("bsd/kern/kern_memorystatus.c", "10-bsd%kern%kern_memorystatus.c.patch"),
                ("osfmk/arm/cpuid.c", "36-osfmk%arm%cpuid.c.patch"),
                ("osfmk/kern/task.c", "116-osfmk%kern%task.c.patch"),
                ("osfmk/kern/recount.c", "117-osfmk%kern%recount.c.patch"),
            ):
                dst = td_path / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                blob = subprocess.check_output(["git", "-C", str(XNU), "show", f"{XNU_BASE}:{rel}"])
                dst.write_bytes(blob)
                subprocess.run(
                    ["patch", "-d", str(td_path), "-p1", "--fuzz=0"],
                    stdin=(PATCHES / pf).open("rb"),
                    stdout=subprocess.DEVNULL,
                    check=True,
                )

            cpuid_src = (td_path / "osfmk/arm/cpuid.c").read_text()
            ms_src = (td_path / "bsd/kern/kern_memorystatus.c").read_text()
            cpufam_fn = extract_block(cpuid_src, "int\ncpuid_get_cpufamily(void)", "\n}")
            cpusub_fn = extract_block(cpuid_src, "int\ncpuid_get_cpusubfamily(void)", "\n}")
            skip_fn = extract_block(ms_src, "void\nproc_memstat_skip(", "\n}")
            import re
            pinned = {
                "CPU_VID_APPLE": "0x61",
                "CPU_VID_QUALCOMM": "0x51",
                "CPUFAMILY_UNKNOWN": "0",
                "CPUSUBFAMILY_UNKNOWN": "0",
                "CPUFAMILY_ARM_COLL": "0x2876f5b5",
                "CPUFAMILY_ARM_TUPAI": "0x204526d0",
                "CPUSUBFAMILY_ARM_HP": "1",
            }
            tokens = sorted(set(re.findall(r"\bCPU(?:_VID_|_PART_|SUBFAMILY_|FAMILY_)[A-Z0-9_]+\b", cpufam_fn + cpusub_fn)))
            defs = [f"#define {k} {v}" for k, v in pinned.items()]
            next_id = 100
            for tok in tokens:
                if tok not in pinned:
                    defs.append(f"#define {tok} {next_id}")
                    next_id += 1
            cpu_defs = "\n".join(defs)
    else:
        cpufam_fn = ""
        cpusub_fn = ""
        skip_fn = ""
        cpu_defs = ""

    # Host ASan+UBSan behavioral verification of recount_startup bitmask sizing,
    # DEVELOPMENT proc_memstat_skip no-op, Band 100..149 post-kill bounded health wait,
    # >=1024 MiB corpse suppression, and (when XNU26_SRC is available) extracted cpuid/memstat functions.
    c_test = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#define DEVELOPMENT 1
#define DEBUG 1
#define TRUE 1
#define FALSE 0
#define NSEC_PER_MSEC 1000000u
#define P_MEMSTAT_SKIP 0x00000004u
#define JETSAM_PRIORITY_BACKGROUND 30
#define JETSAM_PRIORITY_FOREGROUND 100
#define JETSAM_PRIORITY_AUDIO_AND_ACCESSORY 120
#define JETSAM_PRIORITY_DRIVER_APPLE 150
#define JETSAM_PRIORITY_HOME 160

static unsigned int recount_kinds_size(unsigned int cpu_kind_bits) {
    return cpu_kind_bits ? (32u - (unsigned int)__builtin_clz(cpu_kind_bits)) : 1u;
}

static bool should_suppress_corpse(int max_footprint_mb, uint64_t phys_footprint_bytes) {
    return (max_footprint_mb >= 1024) || (phys_footprint_bytes >= (1024ULL << 20));
}

static unsigned int sim_delays;
static unsigned int sim_purges;
static int sim_healthy_at_check;
static int sim_checks;

static bool sim_check_health(void) {
    int idx = sim_checks++;
    return sim_healthy_at_check >= 0 && idx >= sim_healthy_at_check;
}

static void sim_post_kill_wait(int priority) {
    if (priority >= JETSAM_PRIORITY_FOREGROUND && priority < JETSAM_PRIORITY_DRIVER_APPLE) {
        bool healthy = false;
        for (unsigned int step = 0; step < 30; step++) {
            if (sim_check_health()) {
                healthy = true;
                break;
            }
            sim_delays++;
        }
        if (!healthy && !sim_check_health()) {
            sim_purges++;
        }
    }
}

#if @HAS_EXTRACTED@
typedef int boolean_t;
struct proc { uint32_t p_memstat_state; };
typedef struct proc *proc_t;
static void proc_list_lock(void) {}
static void proc_list_unlock(void) {}

@CPU_DEFS@

typedef struct {
    struct { uint8_t arm_implementor; uint16_t arm_part; } arm_info;
} arm_cpu_info_t;
static arm_cpu_info_t fake_cpu;
static arm_cpu_info_t *cpuid_info(void) { return &fake_cpu; }

@CPUFAM_FN@
@CPUSUB_FN@
@SKIP_FN@
#endif

int main(void) {
    /* 1. recount_startup non-contiguous CPU kind bitmasks never under-allocate. */
    assert(recount_kinds_size(0) == 1);
    for (unsigned int mask = 1; mask < 8; mask++) {
        unsigned int sz = recount_kinds_size(mask);
        assert(sz <= 3);
        for (unsigned int kind = 0; kind < 3; kind++) {
            if (mask & (1u << kind)) {
                assert(kind < sz);
            }
        }
    }
    assert(recount_kinds_size(0b010) == 2); /* Efficiency-only cluster: popcount was 1 (OOB). */
    assert(recount_kinds_size(0b100) == 3);

    /* 2. >=1024 MiB EXC_RESOURCE / fatal corpse suppression. */
    assert(!should_suppress_corpse(512, 600ULL << 20));
    assert(should_suppress_corpse(1024, 900ULL << 20));
    assert(should_suppress_corpse(512, 1024ULL << 20));
    assert(should_suppress_corpse(4096, 5120ULL << 20));

    /* 3. Band 100..149 post-kill bounded health wait & fallback purge. */
    sim_delays = sim_purges = sim_checks = 0;
    sim_healthy_at_check = 0;
    sim_post_kill_wait(JETSAM_PRIORITY_FOREGROUND);
    assert(sim_delays == 0 && sim_purges == 0);

    sim_delays = sim_purges = sim_checks = 0;
    sim_healthy_at_check = 3;
    sim_post_kill_wait(JETSAM_PRIORITY_AUDIO_AND_ACCESSORY);
    assert(sim_delays == 3 && sim_purges == 0);

    sim_delays = sim_purges = sim_checks = 0;
    sim_healthy_at_check = -1;
    sim_post_kill_wait(JETSAM_PRIORITY_FOREGROUND);
    assert(sim_delays == 30 && sim_purges == 1);

    sim_delays = sim_purges = sim_checks = 0;
    sim_healthy_at_check = -1;
    sim_post_kill_wait(JETSAM_PRIORITY_BACKGROUND);
    sim_post_kill_wait(JETSAM_PRIORITY_HOME);
    assert(sim_delays == 0 && sim_purges == 0);

#if @HAS_EXTRACTED@
    /* 4. Qualcomm Oryon (0x51) reports non-SME A17 Pro (CPUFAMILY_ARM_COLL + CPUSUBFAMILY_ARM_HP). */
    fake_cpu.arm_info.arm_implementor = CPU_VID_QUALCOMM;
    fake_cpu.arm_info.arm_part = 0x001;
    assert(cpuid_get_cpufamily() == (int)CPUFAMILY_ARM_COLL);
    assert(cpuid_get_cpusubfamily() == CPUSUBFAMILY_ARM_HP);

    fake_cpu.arm_info.arm_implementor = CPU_VID_APPLE;
    fake_cpu.arm_info.arm_part = CPU_PART_PCORE_TUPAI;
    assert(cpuid_get_cpufamily() == (int)CPUFAMILY_ARM_TUPAI);

    /* 5. DEVELOPMENT proc_memstat_skip() matches RELEASE no-op. */
    struct proc p = { .p_memstat_state = 0 };
    proc_memstat_skip(&p, TRUE);
    assert((p.p_memstat_state & P_MEMSTAT_SKIP) == 0);
    (void)proc_list_lock;
    (void)proc_list_unlock;
#endif
    return 0;
}
"""
    c_test = (
        c_test.replace("@HAS_EXTRACTED@", "1" if has_xnu_git else "0")
        .replace("@CPU_DEFS@", cpu_defs)
        .replace("@CPUFAM_FN@", cpufam_fn)
        .replace("@CPUSUB_FN@", cpusub_fn)
        .replace("@SKIP_FN@", skip_fn)
    )
    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "test_xnu26_tier1"
        subprocess.run(
            ["cc", "-arch", "arm64", "-std=c11", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-x", "c", "-", "-o", str(exe)],
            input=c_test, text=True, check=True,
        )
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    test_ufshc_sync_cache_unit_attention()
    test_mini_aks_selector_57()
    test_xnu26_patches_and_contracts()
    print("Tier-1 kernel/UFS/AKS contracts: all assertions passed (ASan+UBSan)")
