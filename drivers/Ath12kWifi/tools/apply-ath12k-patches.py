#!/usr/bin/env python3
"""Apply reviewed patches to generated ath12k copies and record their identity."""
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
tree = root / "out/ath12k-src"
subprocess.run(["python3", str(root / "tools/fetch-sources.py"), "--check"], check=True)
records = []
patches = [("ath12k-vht-rx-mcs.patch", ["dp_rx.c"]),
           ("ath12k-peer-id-zero.patch", ["dp_peer.c"]),
           ("ath12k-encrypted-eapol.patch", ["dp_tx.c", "dp_tx.h", "wifi7/dp_tx.c"]),
           # A station vdev is stopped when its BSS peer is removed, not when its channel context is
           # unassigned: mac80211 moves the station to another context while the peer exists, and the
           # firmware then gets a second start for a vdev it is already running. The vdev is counted
           # twice in num_started_vdevs and the counter no longer matches the firmware, so a later
           # stop underflows it and a reconnect cannot start the vdev again.
           ("ath12k-station-vdev-start-once.patch", ["core.h", "mac.c"]),
           ("ath12k-5ghz-reg-range.patch", ["reg.c"]),
           ("ath12k-scan-counters.patch", ["wmi.c"]),
           ("ath12k-region-11d.patch", ["mac.c", "wmi.c"]),
           ("ath12k-region-replies.patch", ["wmi.c", "reg.c"]),
           ("ath12k-dp-bank-profile-null.patch", ["dp.c"]),
           ("ath12k-awdl-mgmt-rx-hook.patch", ["wmi.c"]),
           ("ath12k-awdl-live-bridge.patch", ["wmi.c", "dp_rx.c", "mac.c", "wifi7/hw.c", "wifi7/dp_rx.c", "wifi7/dp_mon.c"]),
           ("ath12k-awdl-mon-diag.patch", ["wifi7/dp_rx.c", "wifi7/dp_mon.c"]),
           ("ath12k-awdl-monitor-vdev.patch", ["mac.c"]),
           ("ath12k-awdl-offchan-data-compl.patch", ["wmi.c"]),
           ("ath12k-awdl-offchan-data-tx.patch", ["wmi.c"]),
           ("ath12k-awdl-roc-variants.patch", ["mac.c"]),
           ("ath12k-awdl-roc-nonblocking.patch", ["mac.c"]),
           ("ath12k-awdl-reinject-dedup-and-mon-drain.patch", ["wifi7/dp_rx.c", "wifi7/dp_mon.c"]),
           ("ath12k-he-rx-tx-mcs-clamp.patch", ["dp_rx.c", "dp_htt.c", "wifi7/dp_tx.c"]),
           ("ath12k-awdl-mon-dot11-offset.patch", ["wifi7/dp_mon.c"]),
           ("ath12k-awdl-hw-datapath.patch",
            ["core.h", "dp.c", "dp_tx.c", "peer.c", "wifi7/dp_tx.c",
             "dp_rx.c", "wifi7/dp_rx.c", "wifi7/dp_mon.c", "wmi.c", "mac.c", "core.c"])]
for name, targets in patches:
    patch = root / "tools/patches" / name
    inputs = {}
    for target in targets:
        destination = tree / target
        inputs[target] = destination.read_bytes()
        if destination.is_symlink():
            destination.unlink()
            destination.write_bytes(inputs[target])
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(patch)], cwd=tree, check=True)
    for target in targets:
        original = root / "deps/linux/drivers/net/wireless/ath/ath12k" / target
        records.append({"patch": name, "target": target,
                        "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
                        "upstream_sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
                        "input_sha256": hashlib.sha256(inputs[target]).hexdigest(),
                        "output_sha256": hashlib.sha256((tree / target).read_bytes()).hexdigest()})
(root / "out/ath12k-patches.json").write_text(json.dumps(records, indent=2) + "\n")
