#!/usr/bin/env python3
"""
Host test harness for Work Package 3B (WP-3B) Wi-Fi 7 / WCN7850 optimizations.

Executes genuine compiled C host unit test (test-wp3b-wifi-native.c) verifying:
1. DesignWare PCIe Root Complex MSI receiver W1C logic and per-vector masking.
2. EP MSI capability calculation (MME = MMC alignment) and pre/post-reset address alignment.
3. DMA coherent chunk recycling pool allocation and recycling.
4. Multithreaded bounded wakeup synchronization preventing lost wakeups.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS_DIR = ROOT / "tools/tests"
TEST_C = TESTS_DIR / "test-wp3b-wifi-native.c"


def test_line_counts():
    for name in (
        "tools/tests/test-wp3b-wifi-native.c",
        "wifi/lx/ath12k/lx_mac80211.c",
        "wifi/lx/ath12k/lx_pci.c",
        "wifi/lx/src/lx_80211.c",
        "wifi/lx/src/lx_80211.h",
        "wifi/lx/src/lx_80211_heard.inc",
        "wifi/lx/src/lx_base.c",
        "wifi/lx/src/lx_join.c",
        "wifi/lx/src/lx_timer.inc",
        "xnu/files/bsd/dev/annibale/annibale_apple80211.c",
        "xnu/files/bsd/dev/annibale/annibale_lx.c",
        "xnu/files/bsd/dev/annibale/annibale_net.c",
        "xnu/files/bsd/dev/annibale/annibale_net_csum.h",
        "xnu/files/bsd/dev/annibale/annibale_qrtr.c",
        "xnu/files/bsd/dev/annibale/annibale_sta.c",
        "xnu/files/bsd/dev/mhi/mhi_pcie.c",
        "xnu/files/bsd/dev/mhi/mhi_pcie_db.inc",
        "xnu/files/bsd/dev/mhi/mhi_pcie_fw.c",
        "xnu/files/bsd/dev/mhi/mhi_pcie_recovery.inc",
        "xnu/files/bsd/dev/mhi/mhi_pcie_sleep.inc",
        "xnu/files/bsd/sys/annibale_sta.h",
    ):
        with (ROOT / name).open() as source:
            assert sum(1 for _ in source) < 1200, name


def run_real_c_host_test():
    """Compile and execute genuine C host test verifying MSI W1C, chunk pool recycling, and bounded wakeup."""
    assert TEST_C.exists(), f"Source file {TEST_C} not found"

    with tempfile.TemporaryDirectory() as tmpdir:
        source = (ROOT / "wifi/lx/src/lx_base.c").read_text()
        start = source.index("#define COHERENT_CHUNKS")
        end = source.index("\n}", source.index("\nkmem_free(", start)) + 2
        (Path(tmpdir) / "lx_dma.inc").write_text(source[start:end] + "\n")
        bin_path = Path(tmpdir) / "test-wp3b-wifi-native"
        cmd_compile = [
            "xcrun", "clang",
            "-Wall", "-Werror", "-O2", "-I", tmpdir, "-fsanitize=address,undefined",
            str(TEST_C),
            "-o", str(bin_path)
        ]
        res_compile = subprocess.run(cmd_compile, capture_output=True, text=True)
        assert res_compile.returncode == 0, f"Compilation failed:\n{res_compile.stderr}"

        cmd_run = [str(bin_path)]
        res_run = subprocess.run(cmd_run, capture_output=True, text=True)
        print(res_run.stdout)
        if res_run.stderr:
            print(res_run.stderr, file=sys.stderr)
        assert res_run.returncode == 0, f"Test execution failed with code {res_run.returncode}"
        assert "ALL WP-3B UNIT TESTS PASSED SUCCESSFULLY!" in res_run.stdout, \
            "Expected completion banner missing from test execution"


if __name__ == "__main__":
    test_line_counts()
    run_real_c_host_test()
    print("\nALL WP-3B VALIDATION CHECKS PASSED SUCCESSFULLY!")
