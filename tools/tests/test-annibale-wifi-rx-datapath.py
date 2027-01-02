#!/usr/bin/env python3
"""Host unit tests for WCN7850 RX datapath, A-MSDU decapsulation, skb expansion, and RX checksums.

Compiles production C code from:
- wifi/lx/src/lx_base.c (lkpi_kmalloc, lkpi_kfree, linuxkpi_dev_alloc_skb, linuxkpi_kfree_skb, lx_pskb_expand_head)
- wifi/lx/src/lx_80211_heard.inc and lx_80211.c (ethernet_frame_received, lx_rx_amsdu_deliver, to_ethernet,
  ethernet_received, linuxkpi_ieee80211_rx)
- xnu/files/bsd/dev/annibale/annibale_net_csum.h (annibale_net_rx_csum_flags)
- wifi/lx/ath12k/patches/0015-fix-wcn7850-rx-decap-and-coalesce.patch applied to ath12k
  (ath12k_hal_extract_rx_desc_data_wcn7850, ath12k_dp_rx_h_undecap_nwifi, ath12k_dp_rx_h_undecap,
  ath12k_wifi7_dp_rx_h_csum_offload)
"""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
LX_BASE = (ROOT / "wifi/lx/src/lx_base.c").read_text()
LX_HEARD = (ROOT / "wifi/lx/src/lx_80211_heard.inc").read_text()
LX_80211 = (ROOT / "wifi/lx/src/lx_80211.c").read_text()
LX_80211_H = (ROOT / "wifi/lx/src/lx_80211.h").read_text()
CSUM_H_PATH = ROOT / "xnu/files/bsd/dev/annibale/annibale_net_csum.h"
ATH_SRC = ROOT / "xnu-deps/build/ath12k/src/ath12k"
PATCH_0015 = ROOT / "wifi/lx/ath12k/patches/0015-fix-wcn7850-rx-decap-and-coalesce.patch"


def section(text: str, start: str, end: str) -> str:
    idx = text.index(start)
    return text[idx:text.index(end, idx)]


def extract_fn(text: str, marker: str) -> str:
    pos = text.index(marker)
    line_start = text.rfind("\n", 0, pos) + 1
    prev_nl = text.rfind("\n", 0, max(0, line_start - 1))
    if prev_nl != -1 and text[prev_nl + 1:line_start].strip().startswith(("static", "void", "bool", "int", "u8", "u16", "u32")):
        line_start = prev_nl + 1
    brace = text.index("{", pos)
    depth = 1
    i = brace + 1
    while depth > 0:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[line_start:i] + "\n"


def prepare_ath12k_sources(work: Path):
    if not (ATH_SRC / "dp_rx.c").is_file():
        subprocess.run(["bash", str(ROOT / "tools/mk-ath12k.sh"), "fetch"], check=True)
    (work / "wifi7").mkdir(parents=True, exist_ok=True)
    for rel in ("dp_rx.c", "hal.h", "mac.c", "wifi7/dp_rx.c", "wifi7/hal_wcn7850.c", "wifi7/hal_rx_desc.h"):
        (work / rel).write_text((ATH_SRC / rel).read_text())
    if "rx_desc_data->is_amsdu" not in (work / "wifi7/hal_wcn7850.c").read_text():
        subprocess.run(["patch", "-s", "--fuzz=0", "-p1", "-d", str(work), "-i", str(PATCH_0015)], check=True)


def build_harness(work: Path) -> str:
    hal_wcn = (work / "wifi7/hal_wcn7850.c").read_text()
    dp_rx = (work / "dp_rx.c").read_text()
    w7_dp_rx = (work / "wifi7/dp_rx.c").read_text()

    base_mem = section(LX_BASE, "/* kmalloc(): the size goes in front", "void *\n_ioremap_attr(")
    base_pool = section(LX_BASE, "#define POOL_SIZE", "#define COHERENT_CHUNKS")
    base_rel = extract_fn(LX_BASE, "pool_release_locked(")
    base_skb = section(LX_BASE, "/* The buffer's description", "/* A copy of a buffer:")

    amsdu_fns = section(LX_HEARD, "static void\nethernet_frame_received(", "__END__") if "__END__" in LX_HEARD else LX_HEARD[LX_HEARD.index("static void\nethernet_frame_received("):]
    rx_80211_fns = (
        extract_fn(LX_80211, "to_ethernet(")
        + extract_fn(LX_80211, "ethernet_received(")
        + extract_fn(LX_80211, "linuxkpi_ieee80211_rx(")
    )
    deliver_macro = section(LX_80211_H, "#ifndef lx_net_deliver_skb", "int lx_ath12k_noise_dbm")

    hal_helpers = (
        section(hal_wcn, "static inline\nbool ath12k_hal_rx_desc_get_first_msdu_wcn7850", "void ath12k_hal_rx_desc_copy_end_tlv_wcn7850")
        + section(hal_wcn, "static inline\nbool ath12k_hal_rx_desc_mac_addr2_valid_wcn7850", "void ath12k_hal_rx_desc_get_crypto_hdr_wcn7850")
        + extract_fn(hal_wcn, "void ath12k_hal_extract_rx_desc_data_wcn7850(")
    )
    undecap_fns = (
        extract_fn(dp_rx, "static void ath12k_dp_rx_h_undecap_nwifi(")
        + extract_fn(dp_rx, "void ath12k_dp_rx_h_undecap(")
    ).replace("EXPORT_SYMBOL(ath12k_dp_rx_h_undecap);", "")
    csum_offload_fn = extract_fn(w7_dp_rx, "static void ath12k_wifi7_dp_rx_h_csum_offload(")
    mpdu_prot_guard = section(
        w7_dp_rx,
        "\tif (rx_info->decap_type == DP_RX_DECAP_TYPE_NATIVE_WIFI ||",
        "\t}\n}\n\nstatic int ath12k_wifi7_dp_rx_msdu_coalesce",
    ) + "\t}\n"

    return f'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "{CSUM_H_PATH}"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
typedef uint16_t __be16;
typedef int gfp_t;

#ifndef __packed
#define __packed __attribute__((packed))
#endif
#ifndef fallthrough
#define fallthrough __attribute__((fallthrough))
#endif
#define ETH_ALEN 6
#define ETH_P_PAE 0x888e
#define GFP_KERNEL 0
#define GFP_ATOMIC 0
#define NET_SKB_PAD 128u
#define LX_POOL_MB 2u
#define LX_RINGS_MB 1u
#define LX_DATA_BUDGET 64u
#define TX_RESERVE (2 * LX_DATA_BUDGET)
#define CHECKSUM_NONE 0
#define CHECKSUM_UNNECESSARY 1
#define roundup2(x, y) (((x) + ((y) - 1)) & ~((uintptr_t)(y) - 1))
#define printf(...) ((void)0)
#define BIT(n) (1ULL << (n))
#define GENMASK(h, l) (((~0ULL) << (l)) & (~0ULL >> (63 - (h))))
#define __le16_to_cpu(x) ((u16)(x))
#define __le32_to_cpu(x) ((u32)(x))
#define __cpu_to_le16(x) ((u16)(x))
#define cpu_to_be16(x) ((u16)((((u16)(x) & 0xffu) << 8) | (((u16)(x) >> 8) & 0xffu)))
#define le16_get_bits(v, m) ((u16)(((u16)(v) & (u16)(m)) / ((u16)(m) & -(u16)(m))))
#define le32_get_bits(v, m) ((u32)(((u32)(v) & (u32)(m)) / ((u32)(m) & -(u32)(m))))
#define le64_get_bits(v, m) ((u64)(((u64)(v) & (u64)(m)) / ((u64)(m) & -(u64)(m))))
static inline unsigned hweight8(u8 w) {{ return (unsigned)__builtin_popcount(w); }}
static inline bool ether_addr_equal(const u8 *a, const u8 *b) {{ return memcmp(a, b, ETH_ALEN) == 0; }}

enum hal_encrypt_type {{
    HAL_ENCRYPT_TYPE_WEP_40 = 0,
    HAL_ENCRYPT_TYPE_WEP_104 = 1,
    HAL_ENCRYPT_TYPE_TKIP_NO_MIC = 2,
    HAL_ENCRYPT_TYPE_WEP_128 = 3,
    HAL_ENCRYPT_TYPE_TKIP_MIC = 4,
    HAL_ENCRYPT_TYPE_WAPI_GCM_SM4 = 5,
    HAL_ENCRYPT_TYPE_CCMP_128 = 6,
    HAL_ENCRYPT_TYPE_OPEN = 7,
    HAL_ENCRYPT_TYPE_CCMP_256 = 8,
    HAL_ENCRYPT_TYPE_GCMP_128 = 9,
    HAL_ENCRYPT_TYPE_AES_GCMP_256 = 10,
    HAL_ENCRYPT_TYPE_WAPI = 11,
}};
enum {{
    HAL_RX_MPDU_ERR_FCS = BIT(0),
    HAL_RX_MPDU_ERR_DECRYPT = BIT(1),
    HAL_RX_MPDU_ERR_TKIP_MIC = BIT(2),
    HAL_RX_MPDU_ERR_AMSDU_ERR = BIT(3),
    HAL_RX_MPDU_ERR_OVERFLOW = BIT(4),
    HAL_RX_MPDU_ERR_MSDU_LEN = BIT(5),
    HAL_RX_MPDU_ERR_MPDU_LEN = BIT(6),
    HAL_TLV_HDR_TAG = GENMASK(9, 1),
}};
enum {{
    DP_RX_DECAP_TYPE_RAW = 0,
    DP_RX_DECAP_TYPE_NATIVE_WIFI = 1,
    DP_RX_DECAP_TYPE_ETHERNET2_DIX = 2,
    DP_RX_DECAP_TYPE_8023 = 3,
}};

#include "{work / 'wifi7/hal_rx_desc.h'}"

struct ieee80211_rx_status {{
    u32 flag;
    unsigned freq;
    int8_t signal;
}};
enum {{
    RX_FLAG_MMIC_ERROR = 1u << 1,
    RX_FLAG_DECRYPTED = 1u << 2,
    RX_FLAG_MMIC_STRIPPED = 1u << 3,
    RX_FLAG_IV_STRIPPED = 1u << 4,
    RX_FLAG_FAILED_FCS_CRC = 1u << 5,
    RX_FLAG_8023 = 1u << 6,
}};

struct hal_rx_desc_data {{
    struct ieee80211_rx_status *rx_status;
    u32 phy_meta_data;
    u32 err_bitmap;
    u32 enctype;
    u32 msdu_done:1,
        is_decrypted:1,
        ip_csum_fail:1,
        l4_csum_fail:1,
        is_first_msdu:1,
        is_last_msdu:1,
        mesh_ctrl_present:1,
        addr2_present:1,
        is_mcbc:1,
        seq_ctl_valid:1,
        fc_valid:1,
        is_amsdu:1;
    u16 msdu_len;
    u16 peer_id;
    u16 seq_no;
    u8 *addr2;
    u8 pkt_type;
    u8 l3_pad_bytes;
    u8 decap_type;
    u8 bw;
    u8 rate_mcs;
    u8 nss;
    u8 sgi;
    u8 tid;
}};

struct skb_shared_info {{ uint32_t unused; }};
struct ath12k_skb_rxcb {{
    struct hal_rx_desc *rx_desc;
    u8 tid;
    bool is_first_msdu, is_last_msdu, is_mcbc, is_eapol;
}};
struct sk_buff {{
    struct sk_buff *next, *prev;
    uint8_t *head, *data, *tail, *end;
    uint32_t len, truesize;
    uint8_t ip_summed;
    uint16_t mac_header, l3hdroff, l4hdroff;
    uint8_t cb[64];
    struct ieee80211_rx_status rxcb_status;
    struct skb_shared_info *shinfo;
    void *m;
}};
static inline void skb_reset_tail_pointer(struct sk_buff *s) {{ s->tail = s->data; }}
static inline void skb_reserve(struct sk_buff *s, unsigned n) {{ s->data += n; s->tail += n; }}
static inline uint8_t *skb_put(struct sk_buff *s, unsigned n) {{
    uint8_t *p = s->tail;
    assert(s->tail + n <= s->end);
    s->tail += n;
    s->len += n;
    return p;
}}
static inline uint8_t *skb_push(struct sk_buff *s, unsigned n) {{
    assert(s->data - n >= s->head);
    s->data -= n;
    s->len += n;
    return s->data;
}}
static inline uint8_t *skb_pull(struct sk_buff *s, unsigned n) {{
    assert(n <= s->len);
    s->data += n;
    s->len -= n;
    return s->data;
}}
static inline struct ath12k_skb_rxcb *ATH12K_SKB_RXCB(struct sk_buff *s) {{ return (struct ath12k_skb_rxcb *)s->cb; }}
static inline struct ieee80211_rx_status *IEEE80211_SKB_RXCB(struct sk_buff *s) {{ return &s->rxcb_status; }}

static void *lx_os_alloc(unsigned long sz) {{ return calloc(1, sz); }}
static void lx_os_free(void *p, unsigned long sz) {{ (void)sz; free(p); }}
static uint8_t *radio_backing;
static void *lx_os_radio_memory(unsigned long sz, unsigned long long *pa) {{
    radio_backing = calloc(1, sz);
    *pa = 0x80000000ULL;
    return radio_backing;
}}
static void lx_os_lock(void) {{}}
static void lx_os_unlock(void) {{}}
static const void *tx_waiting;
static void lx_os_wakeup(const void *p) {{ (void)p; }}

{base_mem}
{base_pool}
{base_rel}
{base_skb}
static void dev_kfree_skb_any(struct sk_buff *s) {{ linuxkpi_kfree_skb(s); }}

/* --- ath12k undecap + hal_wcn7850 wrappers --- */
#define DP_MAX_NWIFI_HDR_LEN 30
#define IEEE80211_STYPE_QOS_DATA 0x0080
#define IEEE80211_FCTL_ORDER 0x8000
#define IEEE80211_FCTL_PROTECTED 0x4000
#define IEEE80211_QOS_CTL_LEN 2
#define IEEE80211_QOS_CTL_A_MSDU_PRESENT 0x0080
#define IEEE80211_QOS_CTL_MESH_CONTROL_PRESENT 0x0100
struct ieee80211_hdr {{
    __le16 frame_control;
    __le16 duration_id;
    u8 addr1[ETH_ALEN], addr2[ETH_ALEN], addr3[ETH_ALEN];
    __le16 seq_ctrl;
    u8 addr4[ETH_ALEN];
}} __packed;
struct ethhdr {{ u8 h_dest[ETH_ALEN], h_source[ETH_ALEN]; __be16 h_proto; }} __packed;
struct ath12k_dp {{ int hal; }};
struct ath12k_pdev_dp {{ struct ath12k_dp *dp; }};
static size_t ieee80211_hdrlen(__le16 fc) {{
    size_t len = 24;
    if ((fc & 0x0300u) == 0x0300u) len += 6;
    if ((fc & 0x008cu) == 0x0088u) len += 2;
    if ((fc & 0x8080u) == 0x8080u) len += 4;
    return len;
}}
static unsigned ath12k_dp_rx_crypto_param_len(struct ath12k_pdev_dp *p, enum hal_encrypt_type e) {{
    (void)p;
    return e == HAL_ENCRYPT_TYPE_OPEN ? 0 : 8;
}}
static void ath12k_dp_rx_desc_get_crypto_header(int hal, struct hal_rx_desc *d, u8 *out, enum hal_encrypt_type e) {{
    (void)hal; (void)d; (void)e;
    memset(out, 0x11, 8);
}}
static unsigned undecap_raw_calls, undecap_eth_calls;
static void ath12k_dp_rx_h_undecap_raw(struct ath12k_pdev_dp *p, struct sk_buff *m,
    enum hal_encrypt_type e, struct ieee80211_rx_status *s, bool dec) {{
    (void)p; (void)m; (void)e; (void)s; (void)dec;
    undecap_raw_calls++;
}}
static void ath12k_dp_rx_h_undecap_eth(struct ath12k_pdev_dp *p, struct sk_buff *m,
    enum hal_encrypt_type e, struct hal_rx_desc_data *ri) {{
    (void)p; (void)m; (void)e; (void)ri;
    undecap_eth_calls++;
}}

{hal_helpers}
{undecap_fns}
{csum_offload_fn}

static void run_mpdu_post_undecap(struct sk_buff *msdu, struct hal_rx_desc_data *rx_info, bool is_decrypted) {{
    struct ieee80211_hdr *hdr;
    if (!is_decrypted || rx_info->is_mcbc) {{
        return;
    }}
{mpdu_prot_guard}
}}

/* --- lx_80211 RX delivery --- */
enum {{ ANNIBALE_STA_OPEN = 0, ANNIBALE_STA_WPA2_PSK = 1, IEEE80211_STA_ASSOC = 3 }};
struct ieee80211_hw {{ int dummy; }};
struct ieee80211_sta {{ int dummy; }};
struct napi_struct {{ int dummy; }};
struct list_head {{ int dummy; }};
struct lx_radio {{
    struct ieee80211_hw hw;
    int security, reached;
    bool joined;
    unsigned frames, others, received, received_group;
    unsigned pending_eapol_len;
    uint8_t pending_eapol[256];
}};
static struct lx_radio *lx_radio_of(struct ieee80211_hw *hw) {{
    return (struct lx_radio *)((uint8_t *)hw - offsetof(struct lx_radio, hw));
}}
struct captured_rx {{
    uint8_t data[1514];
    unsigned len;
    int csum_ok;
}};
static struct captured_rx rx_log[8];
static unsigned rx_log_count, handshake_count;
static void lx_os_net_input_csum(const unsigned char *frame, unsigned long length, int csum_ok) {{
    assert(rx_log_count < 8 && length <= 1514);
    memcpy(rx_log[rx_log_count].data, frame, length);
    rx_log[rx_log_count].len = (unsigned)length;
    rx_log[rx_log_count].csum_ok = csum_ok;
    rx_log_count++;
}}
static void lx_handshake_message(struct lx_radio *r, const uint8_t *f, unsigned l) {{
    (void)r; (void)f; (void)l;
    handshake_count++;
}}
static void lx_awdl_receive(struct ieee80211_hw *h, const uint8_t *d, unsigned l, unsigned f, int8_t s, bool m) {{
    (void)h; (void)d; (void)l; (void)f; (void)s; (void)m;
}}
static void heard(struct lx_radio *r, const uint8_t *d, unsigned l, const struct ieee80211_rx_status *s) {{
    (void)r; (void)d; (void)l; (void)s;
}}
static void management_received(struct lx_radio *r, const uint8_t *d, unsigned l, const struct ieee80211_rx_status *s) {{
    (void)r; (void)d; (void)l; (void)s;
}}

{deliver_macro}
{amsdu_fns}
{rx_80211_fns}

static unsigned append_amsdu_subframe(uint8_t *dst, const uint8_t da[6], const uint8_t sa[6],
    uint16_t etype, const uint8_t *payload, unsigned plen, bool pad_to_4) {{
    unsigned sub_len = 8u + plen;
    memcpy(dst, da, 6);
    memcpy(dst + 6, sa, 6);
    dst[12] = (uint8_t)(sub_len >> 8);
    dst[13] = (uint8_t)sub_len;
    dst[14] = 0xaa; dst[15] = 0xaa; dst[16] = 0x03;
    dst[17] = 0x00; dst[18] = 0x00; dst[19] = 0x00;
    dst[20] = (uint8_t)(etype >> 8);
    dst[21] = (uint8_t)etype;
    memcpy(dst + 22, payload, plen);
    unsigned total = 14u + sub_len;
    if (pad_to_4 && (total & 3u) != 0) {{
        unsigned pad = 4u - (total & 3u);
        memset(dst + total, 0, pad);
        total += pad;
    }}
    return total;
}}

int main(void) {{
    assert(lx_pool_init() == 0);
    unsigned slots_initial = pool.free_count;

    /* 1. lx_pskb_expand_head: in-place <= 4096 B keeps SMMU pool slot; > 4096 B moves to heap and frees slot. */
    struct sk_buff *skb = linuxkpi_dev_alloc_skb(2048, GFP_ATOMIC);
    assert(skb != NULL && pool.free_count == slots_initial - 1);
    uint8_t *orig_head = skb->head;
    /* Simulate 392-byte hal_rx_desc before skb->data plus 1656-byte first MSDU chunk. */
    memset(skb->data, 0x5a, 392);
    skb_put(skb, 2048);
    skb_pull(skb, 392);
    memset(skb->data, 0xc3, 1656);
    assert(lx_pskb_expand_head(skb, 0, 1500, GFP_ATOMIC) == 0);
    assert(skb->head == orig_head && pool.free_count == slots_initial - 1);
    assert((size_t)(skb->end - skb->head) == 2048u + NET_SKB_PAD + 1500u);

    /* Expand beyond 4096 B (e.g. 7 KB coalesced A-MSDU): must preserve [head..data) hal_rx_desc and return slot. */
    assert(lx_pskb_expand_head(skb, 0, 4096, GFP_ATOMIC) == 0);
    assert(skb->head != orig_head && !in_pool(skb->head, 1));
    assert(pool.free_count == slots_initial);
    for (unsigned i = 0; i < 392; i++) assert(*(skb->data - 392 + i) == 0x5a);
    for (unsigned i = 0; i < 1656; i++) assert(skb->data[i] == 0xc3);
    uint8_t *more = skb_put(skb, 4000);
    memset(more, 0x7e, 4000);
    assert(skb->len == 5656);
    assert(lx_pskb_expand_head(skb, -1, 0, GFP_ATOMIC) == -EINVAL);
    assert(lx_pskb_expand_head(skb, 0, 20000, GFP_ATOMIC) == -ENOMEM);
    linuxkpi_kfree_skb(skb);
    assert(pool.free_count == slots_initial && allocations == 0 && allocated == 0);

    /* 2. ath12k_hal_extract_rx_desc_data_wcn7850: multi-buffer MSDU reads msdu_end from ldesc + gates csum. */
    struct hal_rx_desc first_desc, last_desc;
    struct hal_rx_desc_data rxi;
    memset(&first_desc, 0, sizeof(first_desc));
    memset(&last_desc, 0, sizeof(last_desc));
    memset(&rxi, 0, sizeof(rxi));

    first_desc.u.wcn7850.mpdu_start.info4 = RX_MPDU_START_INFO4_ENCRYPT_INFO_VALID |
        RX_MPDU_START_INFO4_MPDU_FCTRL_VALID | RX_MPDU_START_INFO4_MPDU_SEQ_CTRL_VALID | (42u << 20);
    first_desc.u.wcn7850.mpdu_start.info2 = (HAL_ENCRYPT_TYPE_CCMP_128 << 2) | (5u << 15);
    first_desc.u.wcn7850.mpdu_start.info6 = RX_MPDU_START_INFO6_AMSDU_PRESENT;
    first_desc.u.wcn7850.mpdu_start.sw_peer_id = 7;

    /* Leave first_desc.msdu_end all-zero (hardware only writes msdu_end in last_desc). */
    last_desc.u.wcn7850.msdu_end.info5 = (1u << 14) | (1u << 15); /* first_msdu | last_msdu */
    last_desc.u.wcn7850.msdu_end.info10 = 2400u;
    last_desc.u.wcn7850.msdu_end.info11 = (DP_RX_DECAP_TYPE_8023 << 8) |
        RX_MSDU_END_INFO11_IPV4 | RX_MSDU_END_INFO11_TCP |
        RX_MSDU_END_INFO11_IP_FIXED_HDR_VALID | RX_MSDU_END_INFO11_IP_TCP_UDP_HDR_VALID;
    last_desc.u.wcn7850.msdu_end.info12 = (9u << 14) | (2u << 18) | (3u << 24); /* MCS 9, 80 MHz, 2SS */
    last_desc.u.wcn7850.msdu_end.phy_meta_data = 0x143c0024u;
    last_desc.u.wcn7850.msdu_end.info14 = RX_MSDU_END_INFO14_MSDU_DONE |
        (RX_DESC_DECRYPT_STATUS_CODE_OK << 10);

    ath12k_hal_extract_rx_desc_data_wcn7850(&rxi, &first_desc, &last_desc);
    assert(rxi.decap_type == DP_RX_DECAP_TYPE_8023);
    assert(rxi.is_amsdu == 1 && rxi.is_decrypted == 1 && rxi.msdu_done == 1);
    assert(rxi.msdu_len == 2400 && rxi.rate_mcs == 9 && rxi.bw == 2 && rxi.nss == 2);
    assert(rxi.phy_meta_data == 0x143c0024u);
    assert(rxi.ip_csum_fail == 0 && rxi.l4_csum_fail == 0);

    /* Unparsed / fragmented / RAW frames must report csum_fail=1 -> CHECKSUM_NONE. */
    struct sk_buff *cskb = linuxkpi_dev_alloc_skb(256, GFP_ATOMIC);
    ath12k_wifi7_dp_rx_h_csum_offload(cskb, &rxi);
    assert(cskb->ip_summed == CHECKSUM_UNNECESSARY);

    last_desc.u.wcn7850.msdu_end.info11 |= RX_MSDU_END_INFO11_IP_FRAG;
    ath12k_hal_extract_rx_desc_data_wcn7850(&rxi, &first_desc, &last_desc);
    ath12k_wifi7_dp_rx_h_csum_offload(cskb, &rxi);
    assert(cskb->ip_summed == CHECKSUM_NONE);

    last_desc.u.wcn7850.msdu_end.info11 = (DP_RX_DECAP_TYPE_RAW << 8) |
        RX_MSDU_END_INFO11_IPV4 | RX_MSDU_END_INFO11_TCP |
        RX_MSDU_END_INFO11_IP_FIXED_HDR_VALID | RX_MSDU_END_INFO11_IP_TCP_UDP_HDR_VALID;
    ath12k_hal_extract_rx_desc_data_wcn7850(&rxi, &first_desc, &last_desc);
    ath12k_wifi7_dp_rx_h_csum_offload(cskb, &rxi);
    assert(cskb->ip_summed == CHECKSUM_NONE);
    linuxkpi_kfree_skb(cskb);

    /* 3. DP_RX_DECAP_TYPE_8023 undecap converts SNAP subframe to Ethernet II without corrupting DA[1] (0x40). */
    struct ath12k_dp dp = {{ .hal = 0 }};
    struct ath12k_pdev_dp dp_pdev = {{ .dp = &dp }};
    struct ieee80211_rx_status rxs = {{ .flag = RX_FLAG_DECRYPTED | RX_FLAG_IV_STRIPPED }};
    struct sk_buff *s8023 = linuxkpi_dev_alloc_skb(512, GFP_ATOMIC);
    const uint8_t sta_mac[6] = {{ 0x02, 0x55, 0x66, 0x77, 0x88, 0x99 }}; /* sta_mac[1] has bit 0x40 set */
    const uint8_t ap_mac[6]  = {{ 0x10, 0x22, 0x33, 0x44, 0x55, 0x66 }};
    uint8_t tls_chunk[64];
    for (unsigned i = 0; i < sizeof(tls_chunk); i++) tls_chunk[i] = (uint8_t)(0x20 + i);
    uint8_t sub_raw[128];
    unsigned sub_raw_len = append_amsdu_subframe(sub_raw, sta_mac, ap_mac, 0x0800, tls_chunk, sizeof(tls_chunk), false);
    memcpy(skb_put(s8023, sub_raw_len), sub_raw, sub_raw_len);
    memset(&rxi, 0, sizeof(rxi));
    rxi.rx_status = &rxs;
    rxi.decap_type = DP_RX_DECAP_TYPE_8023;
    ath12k_dp_rx_h_undecap(&dp_pdev, s8023, &last_desc, HAL_ENCRYPT_TYPE_CCMP_128, true, &rxi);
    run_mpdu_post_undecap(s8023, &rxi, true);
    assert(rxi.decap_type == DP_RX_DECAP_TYPE_ETHERNET2_DIX);
    assert(s8023->len == 14 + sizeof(tls_chunk));
    assert(memcmp(s8023->data, sta_mac, 6) == 0); /* DA[1] == 0x55 preserved */
    assert(memcmp(s8023->data + 6, ap_mac, 6) == 0);
    assert(s8023->data[12] == 0x08 && s8023->data[13] == 0x00);
    assert(memcmp(s8023->data + 14, tls_chunk, sizeof(tls_chunk)) == 0);
    linuxkpi_kfree_skb(s8023);

    /* CVE-2020-24588 spoofed DA == aa:aa:03:00:00:00 in DP_RX_DECAP_TYPE_8023 must NOT promote to ETHERNET2_DIX. */
    struct sk_buff *spoof8023 = linuxkpi_dev_alloc_skb(256, GFP_ATOMIC);
    const uint8_t spoof_da[6] = {{ 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 }};
    unsigned sp_len = append_amsdu_subframe(sub_raw, spoof_da, ap_mac, 0x0800, tls_chunk, 32, false);
    memcpy(skb_put(spoof8023, sp_len), sub_raw, sp_len);
    rxi.decap_type = DP_RX_DECAP_TYPE_8023;
    ath12k_dp_rx_h_undecap(&dp_pdev, spoof8023, &last_desc, HAL_ENCRYPT_TYPE_CCMP_128, true, &rxi);
    run_mpdu_post_undecap(spoof8023, &rxi, true);
    assert(rxi.decap_type == DP_RX_DECAP_TYPE_8023);
    linuxkpi_kfree_skb(spoof8023);

    /* Non-SNAP 802.3 frame with DA[1] bit 0x40 set (0x55) must keep DA[1] == 0x55 untouched. */
    struct sk_buff *llc8023 = linuxkpi_dev_alloc_skb(256, GFP_ATOMIC);
    unsigned llc_len = append_amsdu_subframe(sub_raw, sta_mac, ap_mac, 0x0800, tls_chunk, 32, false);
    sub_raw[14] = 0x42; sub_raw[15] = 0x42; /* STP DSAP/SSAP, stays DP_RX_DECAP_TYPE_8023 */
    memcpy(skb_put(llc8023, llc_len), sub_raw, llc_len);
    rxi.decap_type = DP_RX_DECAP_TYPE_8023;
    ath12k_dp_rx_h_undecap(&dp_pdev, llc8023, &last_desc, HAL_ENCRYPT_TYPE_CCMP_128, true, &rxi);
    run_mpdu_post_undecap(llc8023, &rxi, true);
    assert(rxi.decap_type == DP_RX_DECAP_TYPE_8023 && llc8023->data[1] == 0x55);
    linuxkpi_kfree_skb(llc8023);

    /* 4. Unsplit NATIVE_WIFI A-MSDU preserves QOS_CTL_A_MSDU_PRESENT and lx_rx_amsdu_deliver unpacks 3 TLS subframes. */
    struct lx_radio radio;
    memset(&radio, 0, sizeof(radio));
    radio.security = ANNIBALE_STA_WPA2_PSK;
    radio.reached = IEEE80211_STA_ASSOC;
    radio.joined = true;

    struct sk_buff *amsdu_skb = linuxkpi_dev_alloc_skb(2048, GFP_ATOMIC);
    assert(lx_pskb_expand_head(amsdu_skb, 0, 2500, GFP_ATOMIC) == 0);
    struct ieee80211_hdr dot11;
    memset(&dot11, 0, sizeof(dot11));
    dot11.frame_control = 0x0208; /* Data, FromDS (undecap_nwifi adds QOS_DATA + qos_ctl) */
    memcpy(dot11.addr1, sta_mac, 6);
    memcpy(dot11.addr2, ap_mac, 6);
    memcpy(dot11.addr3, ap_mac, 6);
    memcpy(skb_put(amsdu_skb, 24), &dot11, 24);

    uint8_t seg1[1380], seg2[1379], seg3[512];
    memset(seg1, 0x11, sizeof(seg1));
    memset(seg2, 0x22, sizeof(seg2));
    memset(seg3, 0x33, sizeof(seg3));
    uint8_t sub_buf[1500];
    unsigned n1 = append_amsdu_subframe(sub_buf, sta_mac, ap_mac, 0x0800, seg1, sizeof(seg1), true);
    memcpy(skb_put(amsdu_skb, n1), sub_buf, n1);
    unsigned n2 = append_amsdu_subframe(sub_buf, sta_mac, ap_mac, 0x0800, seg2, sizeof(seg2), true);
    memcpy(skb_put(amsdu_skb, n2), sub_buf, n2);
    unsigned n3 = append_amsdu_subframe(sub_buf, sta_mac, ap_mac, 0x86dd, seg3, sizeof(seg3), false);
    memcpy(skb_put(amsdu_skb, n3), sub_buf, n3);

    ATH12K_SKB_RXCB(amsdu_skb)->tid = 0;
    memset(&rxi, 0, sizeof(rxi));
    rxi.rx_status = &rxs;
    rxi.decap_type = DP_RX_DECAP_TYPE_NATIVE_WIFI;
    rxi.is_amsdu = 1;
    rxi.is_first_msdu = 1;
    rxi.is_last_msdu = 1;
    ath12k_dp_rx_h_undecap(&dp_pdev, amsdu_skb, &last_desc, HAL_ENCRYPT_TYPE_CCMP_128, true, &rxi);
    assert((amsdu_skb->data[24] & 0x80) == 0x80);
    amsdu_skb->rxcb_status.flag = RX_FLAG_DECRYPTED | RX_FLAG_IV_STRIPPED;
    amsdu_skb->ip_summed = CHECKSUM_UNNECESSARY;

    rx_log_count = 0;
    linuxkpi_ieee80211_rx(&radio.hw, amsdu_skb, NULL, NULL, NULL);
    assert(rx_log_count == 3 && radio.received == 3 && radio.others == 0);
    assert(rx_log[0].len == 14 + sizeof(seg1) && rx_log[0].data[14] == 0x11 && rx_log[0].csum_ok == 0);
    assert(rx_log[1].len == 14 + sizeof(seg2) && rx_log[1].data[14] == 0x22 && rx_log[1].csum_ok == 0);
    assert(rx_log[2].len == 14 + sizeof(seg3) && rx_log[2].data[12] == 0x86 && rx_log[2].data[14] == 0x33);

    /* CVE-2020-24588 spoofed unsplit A-MSDU must be consumed and dropped without falling back to to_ethernet(). */
    struct sk_buff *spoof_nw = linuxkpi_dev_alloc_skb(512, GFP_ATOMIC);
    uint8_t fake_mpdu[64];
    memset(fake_mpdu, 0, sizeof(fake_mpdu));
    fake_mpdu[0] = 0x88; fake_mpdu[1] = 0x02;
    memcpy(fake_mpdu + 4, sta_mac, 6);
    memcpy(fake_mpdu + 10, ap_mac, 6);
    memcpy(fake_mpdu + 16, ap_mac, 6);
    fake_mpdu[24] = 0x80; /* QoS A-MSDU Present flipped on single-MSDU RFC1042 payload */
    fake_mpdu[26] = 0xaa; fake_mpdu[27] = 0xaa; fake_mpdu[28] = 0x03;
    fake_mpdu[32] = 0x08; fake_mpdu[33] = 0x00;
    memcpy(skb_put(spoof_nw, sizeof(fake_mpdu)), fake_mpdu, sizeof(fake_mpdu));
    spoof_nw->rxcb_status.flag = RX_FLAG_DECRYPTED | RX_FLAG_IV_STRIPPED;
    rx_log_count = 0;
    linuxkpi_ieee80211_rx(&radio.hw, spoof_nw, NULL, NULL, NULL);
    assert(rx_log_count == 0 && radio.others == 1);

    /* 5. RX_FLAG_8023 fast path propagates skb->ip_summed == CHECKSUM_UNNECESSARY to lx_os_net_input_csum. */
    struct sk_buff *fast = linuxkpi_dev_alloc_skb(256, GFP_ATOMIC);
    uint8_t eth_pkt[64];
    memset(eth_pkt, 0, sizeof(eth_pkt));
    memcpy(eth_pkt, sta_mac, 6);
    memcpy(eth_pkt + 6, ap_mac, 6);
    eth_pkt[12] = 0x08; eth_pkt[13] = 0x00;
    memcpy(skb_put(fast, sizeof(eth_pkt)), eth_pkt, sizeof(eth_pkt));
    fast->rxcb_status.flag = RX_FLAG_8023 | RX_FLAG_DECRYPTED;
    fast->ip_summed = CHECKSUM_UNNECESSARY;
    rx_log_count = 0;
    linuxkpi_ieee80211_rx(&radio.hw, fast, NULL, NULL, NULL);
    assert(rx_log_count == 1 && rx_log[0].csum_ok == 1);

    /* 6. Strict annibale_net_rx_csum_flags matrix. */
    uint8_t f4[14 + 20 + 20];
    uint32_t val = 0;
    memset(f4, 0, sizeof(f4));
    f4[12] = 0x08; f4[13] = 0x00;
    f4[14] = 0x45;
    f4[16] = 0x00; f4[17] = 40;
    f4[20] = 0x40; /* DF=1 allowed */
    f4[23] = 6;    /* TCP */
    assert(annibale_net_rx_csum_flags(f4, sizeof(f4), true, &val) == 0x0f00u && val == 0xffffu);
    assert(annibale_net_rx_csum_flags(f4, sizeof(f4), false, &val) == 0u && val == 0u);
    /* IPv4 options (IHL=6) rejected */
    f4[14] = 0x46;
    assert(annibale_net_rx_csum_flags(f4, sizeof(f4), true, &val) == 0u);
    f4[14] = 0x45;
    /* IPv4 MF=1 and fragment offset != 0 rejected */
    f4[20] = 0x20;
    assert(annibale_net_rx_csum_flags(f4, sizeof(f4), true, &val) == 0u);
    f4[20] = 0x00; f4[21] = 0x01;
    assert(annibale_net_rx_csum_flags(f4, sizeof(f4), true, &val) == 0u);
    f4[21] = 0x00;
    /* IPv4 UDP uh_sum == 0 rejected; uh_sum != 0 accepted */
    f4[23] = 17; f4[17] = 28;
    assert(annibale_net_rx_csum_flags(f4, 14 + 28, true, &val) == 0u);
    f4[14 + 20 + 6] = 0x12;
    assert(annibale_net_rx_csum_flags(f4, 14 + 28, true, &val) == 0x0f00u && val == 0xffffu);
    /* ICMP rejected */
    f4[23] = 1;
    assert(annibale_net_rx_csum_flags(f4, 14 + 28, true, &val) == 0u);

    /* IPv6 TCP & UDP vs extension header */
    uint8_t f6[14 + 40 + 20];
    memset(f6, 0, sizeof(f6));
    f6[12] = 0x86; f6[13] = 0xdd;
    f6[14] = 0x60;
    f6[18] = 0x00; f6[19] = 20;
    f6[20] = 6;
    assert(annibale_net_rx_csum_flags(f6, sizeof(f6), true, &val) == 0x0c00u && val == 0xffffu);
    f6[20] = 44; /* Fragment extension header rejected */
    assert(annibale_net_rx_csum_flags(f6, sizeof(f6), true, &val) == 0u);
    f6[20] = 17; f6[19] = 8;
    assert(annibale_net_rx_csum_flags(f6, 14 + 40 + 8, true, &val) == 0u); /* uh_sum == 0 */
    f6[14 + 40 + 7] = 0x01;
    assert(annibale_net_rx_csum_flags(f6, 14 + 40 + 8, true, &val) == 0x0c00u && val == 0xffffu);

    assert(pool.free_count == slots_initial && allocations == 0 && allocated == 0);
    free(radio_backing);
    return 0;
}}
'''


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        prepare_ath12k_sources(work)
        harness = build_harness(work)
        c_path = work / "rx_datapath.c"
        exe_path = work / "rx_datapath"
        c_path.write_text(harness)
        subprocess.run(
            ["clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-Wno-unused-parameter",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             str(c_path), "-o", str(exe_path)],
            check=True,
        )
        subprocess.run([str(exe_path)], check=True)

        mutations = [
            # 1. Reading decap_type from rx_desc instead of ldesc breaks multi-buffer MSDUs.
            (
                "rx_desc_data->decap_type = ath12k_hal_rx_desc_get_decap_type_wcn7850(ldesc);",
                "rx_desc_data->decap_type = ath12k_hal_rx_desc_get_decap_type_wcn7850(rx_desc);",
            ),
            # 2. Restoring FreeBSD LinuxKPI -ENXIO stub in lx_pskb_expand_head breaks coalescing.
            (
                "new_cap = old_cap + (size_t)nhead + (size_t)ntail;",
                "return (-ENXIO); new_cap = old_cap + (size_t)nhead + (size_t)ntail;",
            ),
            # 3. Clearing Protected bit on non-ETHERNET2_DIX corrupts DP_RX_DECAP_TYPE_8023 DA[1].
            (
                "if (rx_info->decap_type == DP_RX_DECAP_TYPE_NATIVE_WIFI ||\n\t    rx_info->decap_type == DP_RX_DECAP_TYPE_RAW)",
                "if (rx_info->decap_type != DP_RX_DECAP_TYPE_ETHERNET2_DIX)",
            ),
            # 4. Dropping QOS_CTL_A_MSDU_PRESENT in ath12k_dp_rx_h_undecap_nwifi drops unsplit A-MSDUs.
            (
                "qos_ctl |= IEEE80211_QOS_CTL_A_MSDU_PRESENT;",
                "(void)0;",
            ),
            # 5. Allowing uh_sum == 0 in annibale_net_rx_csum_flags violates UDP zero-checksum rule.
            (
                "if (csum_val != NULL) {\n\t\t\t*csum_val = 0xffffu;\n\t\t}\n\t\treturn (MBUF_CSUM_DID_IP",
                "if (csum_val != NULL) { *csum_val = 0xffffu; }\n\t\t(void)frag; return (MBUF_CSUM_DID_IP",
            ),
        ]
        # Replace mutation 5 with exact UDP zero-csum check removal in annibale_net_csum.h via -D/copy:
        csum_orig = CSUM_H_PATH.read_text()
        csum_mut = work / "csum_mut.h"
        csum_mut.write_text(csum_orig.replace("(frame[14 + 20 + 6] | frame[14 + 20 + 7]) == 0", "false", 1))
        mutations[4] = (f'#include "{CSUM_H_PATH}"', f'#include "{csum_mut}"')

        for idx, (target, replacement) in enumerate(mutations, 1):
            mut_src = harness.replace(target, replacement, 1)
            assert mut_src != harness, f"mutation {idx} did not match"
            mc = work / f"mut_{idx}.c"
            me = work / f"mut_{idx}"
            mc.write_text(mut_src)
            subprocess.run(["clang", "-std=gnu11", "-Wno-unused-function", str(mc), "-o", str(me)], check=True)
            rc = subprocess.run([str(me)], capture_output=True).returncode
            assert rc != 0, f"mutation {idx} unexpectedly succeeded"

    print("WCN7850 RX datapath, A-MSDU decap, skb expansion, RX checksums, and 5/5 mutations succeeded")


if __name__ == "__main__":
    main()
