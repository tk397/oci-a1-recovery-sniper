#!/usr/bin/env python3
"""
OCI Always Free VM.Standard.A1.Flex Capacity-Report-Gated Recovery Sniper.

All personal OCIDs, SSH keys, and API private keys are injected via environment
variables (encrypted GitHub Actions Secrets). Nothing sensitive is printed to
stdout so this script is safe to run on a public GitHub Actions repository.
"""

import base64
import os
import random
import socket
import sys
import time
from datetime import datetime, timezone

import oci


CLOUD_INIT_SWAP_YAML = """#cloud-config
swap:
  filename: /swapfile
  size: 8G
  maxsize: 8G
bootcmd:
  - [ sh, -c, "if [ ! -f /swapfile ]; then fallocate -l 8G /swapfile && chmod 600 /swapfile && mkswap /swapfile; fi; swapon /swapfile || true" ]
"""

SHAPES = {
    "2/12": (2.0, 12.0),
    "1/6": (1.0, 6.0),
    "1/4": (1.0, 4.0),
    "1/2": (1.0, 2.0),
}
PRIORITY_ORDER = ["2/12", "1/6", "1/4", "1/2"]
FALLBACK_ROTATION = ["2/12", "1/6", "2/12", "1/6", "1/4", "1/2"]


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{ts}] {msg}", flush=True)


def set_github_output(key: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as f:
            f.write(f"{key}={value}\n")


def append_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write(markdown + "\n")


def mask_value(val: str) -> None:
    if val:
        print(f"::add-mask::{val}", flush=True)


def load_env_config() -> dict:
    required = [
        "OCI_USER_OCID",
        "OCI_FINGERPRINT",
        "OCI_TENANCY_OCID",
        "OCI_REGION",
        "OCI_PRIVATE_KEY_PEM",
        "OCI_AD",
        "OCI_BOOT_VOLUME_OCID",
        "OCI_SUBNET_OCID",
        "OCI_SSH_AUTHORIZED_KEYS",
    ]
    missing = [k for k in required if not os.environ.get(k, "").strip()]
    if missing:
        raise RuntimeError(f"Missing required environment variables: {', '.join(missing)}")

    return {
        "oci_config": {
            "user": os.environ["OCI_USER_OCID"].strip(),
            "fingerprint": os.environ["OCI_FINGERPRINT"].strip(),
            "tenancy": os.environ["OCI_TENANCY_OCID"].strip(),
            "region": os.environ["OCI_REGION"].strip(),
            "key_content": os.environ["OCI_PRIVATE_KEY_PEM"].strip(),
        },
        "compartment_id": os.environ["OCI_TENANCY_OCID"].strip(),
        "ad": os.environ["OCI_AD"].strip(),
        "boot_volume_id": os.environ["OCI_BOOT_VOLUME_OCID"].strip(),
        "subnet_id": os.environ["OCI_SUBNET_OCID"].strip(),
        "ssh_authorized_keys": os.environ["OCI_SSH_AUTHORIZED_KEYS"].strip(),
        "display_name": os.environ.get("DISPLAY_NAME", "jsmo-a1").strip(),
        "run_duration_sec": int(os.environ.get("RUN_DURATION_SECONDS", "780")),
    }


def wait_for_running_and_port22(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    compartment_id: str,
    instance_id: str,
    shape_label: str,
) -> None:
    mask_value(instance_id)
    log(f"Post-launch [{shape_label}]: Waiting for instance to reach RUNNING...")
    state = "UNKNOWN"
    for _ in range(36):
        time.sleep(10)
        try:
            inst = compute.get_instance(instance_id).data
            state = inst.lifecycle_state
            log(f"Post-launch [{shape_label}] state: {state}")
            if state == "RUNNING":
                break
        except Exception as exc:
            log(f"Transient error polling instance state: {type(exc).__name__}")

    pub_ip = None
    for _ in range(12):
        try:
            attachments = compute.list_vnic_attachments(
                compartment_id=compartment_id,
                instance_id=instance_id,
            ).data
            if attachments:
                vnic = vnet.get_vnic(attachments[0].vnic_id).data
                if vnic.public_ip:
                    pub_ip = vnic.public_ip
                    mask_value(pub_ip)
                    break
        except Exception as exc:
            log(f"Transient error fetching VNIC: {type(exc).__name__}")
        time.sleep(5)

    ssh_open = False
    if pub_ip:
        log(f"Post-launch [{shape_label}]: Public IP assigned (masked in public log). Checking TCP/22...")
        for _ in range(24):
            try:
                with socket.create_connection((pub_ip, 22), timeout=3):
                    ssh_open = True
                    break
            except OSError:
                time.sleep(10)
        log(f"Post-launch [{shape_label}]: TCP port 22 reachable = {ssh_open}")
    else:
        log(f"Post-launch [{shape_label}]: Public IP not yet reported; check OCI Console or local OCI CLI.")

    set_github_output("LAUNCH_SUCCEEDED", "true")
    set_github_output("WINNING_SHAPE", shape_label)
    set_github_output("SSH_PORT_OPEN", str(ssh_open).lower())
    append_step_summary(
        f"## OCI VM Launched Successfully\n"
        f"- **Shape**: `VM.Standard.A1.Flex` (`{shape_label}`)\n"
        f"- **Lifecycle State**: `{state}`\n"
        f"- **TCP Port 22 Reachable**: `{ssh_open}`\n"
        f"- Run `oci compute instance list-vnics` locally or check OCI Console for your new Public IP.\n"
    )


def check_no_active_instance(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    compartment_id: str,
) -> str:
    try:
        instances = compute.list_instances(
            compartment_id=compartment_id,
            retry_strategy=oci.retry.NoneRetryStrategy(),
        ).data
    except oci.exceptions.ServiceError as err:
        if err.status == 429 or "TooManyRequests" in (err.code or ""):
            return "RATE_LIMITED"
        if err.status in (500, 502, 503, 504):
            return "TRANSIENT_ERROR"
        log(f"Fatal ServiceError listing instances: status={err.status} code={err.code} msg={err.message}")
        return "FATAL_ERROR"
    except Exception as exc:
        log(f"Transient network error listing instances: {type(exc).__name__}")
        return "TRANSIENT_ERROR"

    active = [i for i in instances if i.lifecycle_state not in ("TERMINATED", "TERMINATING")]
    if active:
        inst = active[0]
        sc = inst.shape_config
        lbl = f"existing-{int(sc.ocpus)}/{int(sc.memory_in_gbs)}" if sc else "existing"
        log(f"Active instance already exists in state {inst.lifecycle_state} ({lbl}). Stopping sniper.")
        wait_for_running_and_port22(compute, vnet, compartment_id, inst.id, lbl)
        return "EXISTS"

    return "OK"


def poll_capacity_sensor(
    compute: oci.core.ComputeClient,
    compartment_id: str,
    ad: str,
) -> tuple[str, str | None]:
    shape_avails = [
        oci.core.models.CreateCapacityReportShapeAvailabilityDetails(
            instance_shape="VM.Standard.A1.Flex",
            instance_shape_config=oci.core.models.CapacityReportInstanceShapeConfig(
                ocpus=ocpus,
                memory_in_gbs=mem_gb,
            ),
        )
        for ocpus, mem_gb in (SHAPES[k] for k in PRIORITY_ORDER)
    ]
    details = oci.core.models.CreateComputeCapacityReportDetails(
        availability_domain=ad,
        compartment_id=compartment_id,
        shape_availabilities=shape_avails,
    )
    try:
        resp = compute.create_compute_capacity_report(
            create_compute_capacity_report_details=details,
            retry_strategy=oci.retry.NoneRetryStrategy(),
        ).data
    except oci.exceptions.ServiceError as err:
        if err.status == 429 or "TooManyRequests" in (err.code or ""):
            return ("RATE_LIMITED", None)
        return ("TRANSIENT_ERROR", None)
    except Exception:
        return ("TRANSIENT_ERROR", None)

    avail_map = {}
    for item in resp.shape_availabilities:
        sc = item.instance_shape_config
        lbl = f"{int(sc.ocpus)}/{int(sc.memory_in_gbs)}"
        avail_map[lbl] = item.availability_status

    for pref in PRIORITY_ORDER:
        if avail_map.get(pref) == "AVAILABLE":
            return ("AVAILABLE", pref)

    return ("OUT_OF_CAPACITY", None)


def attempt_launch(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    cfg: dict,
    cycle: int,
    shape_label: str,
    trigger_reason: str,
) -> str:
    ocpus, mem_gb = SHAPES[shape_label]
    user_data_b64 = base64.b64encode(CLOUD_INIT_SWAP_YAML.encode("utf-8")).decode("ascii")

    details = oci.core.models.LaunchInstanceDetails(
        availability_domain=cfg["ad"],
        compartment_id=cfg["compartment_id"],
        display_name=cfg["display_name"],
        shape="VM.Standard.A1.Flex",
        shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
            ocpus=ocpus,
            memory_in_gbs=mem_gb,
        ),
        source_details=oci.core.models.InstanceSourceViaBootVolumeDetails(
            boot_volume_id=cfg["boot_volume_id"],
        ),
        create_vnic_details=oci.core.models.CreateVnicDetails(
            subnet_id=cfg["subnet_id"],
            assign_public_ip=True,
        ),
        is_pv_encryption_in_transit_enabled=True,
        launch_options=oci.core.models.LaunchOptions(
            boot_volume_type="PARAVIRTUALIZED",
            firmware="UEFI_64",
            is_consistent_volume_naming_enabled=True,
            is_pv_encryption_in_transit_enabled=True,
            network_type="PARAVIRTUALIZED",
            remote_data_volume_type="PARAVIRTUALIZED",
        ),
        metadata={
            "ssh_authorized_keys": cfg["ssh_authorized_keys"],
            "user_data": user_data_b64,
        },
    )

    try:
        inst = compute.launch_instance(
            launch_instance_details=details,
            retry_strategy=oci.retry.NoneRetryStrategy(),
        ).data
        log(f"SUCCESS on Cycle #{cycle} [{shape_label}] ({trigger_reason})! Lifecycle={inst.lifecycle_state}")
        wait_for_running_and_port22(compute, vnet, cfg["compartment_id"], inst.id, shape_label)
        return "SUCCEEDED"
    except oci.exceptions.ServiceError as err:
        msg = err.message or ""
        if "Out of host capacity" in msg or "Out of capacity" in msg:
            log(f"Cycle #{cycle} [{shape_label}] ({trigger_reason}): Out of host capacity.")
            return "OUT_OF_CAPACITY"
        if err.status == 429 or "TooManyRequests" in (err.code or ""):
            return "RATE_LIMITED"
        if err.status in (502, 503, 504):
            log(f"Cycle #{cycle} [{shape_label}] ({trigger_reason}): Transient HTTP {err.status}.")
            return "TRANSIENT_ERROR"
        log(f"Cycle #{cycle} [{shape_label}] ({trigger_reason}): Fatal HTTP {err.status} ({err.code}): {msg}")
        return "FATAL_ERROR"
    except Exception as exc:
        log(f"Cycle #{cycle} [{shape_label}] ({trigger_reason}): Transient network error ({type(exc).__name__}).")
        return "TRANSIENT_ERROR"


def main() -> int:
    cfg = load_env_config()
    oci.config.validate_config(cfg["oci_config"])

    compute = oci.core.ComputeClient(cfg["oci_config"])
    vnet = oci.core.VirtualNetworkClient(cfg["oci_config"])

    start_mono = time.monotonic()
    deadline = start_mono + cfg["run_duration_sec"]

    log(
        f"Starting 15x Capacity-Report-Gated Always Free Sniper "
        f"(duration={cfg['run_duration_sec']}s, shapes=[2/12, 1/6, 1/4, 1/2])..."
    )

    init_status = check_no_active_instance(compute, vnet, cfg["compartment_id"])
    if init_status == "EXISTS":
        return 0
    if init_status == "FATAL_ERROR":
        return 1

    sensor_min = 13
    sensor_max = 17
    min_launch_cooldown = 98
    polls_per_fallback = 10

    # Vary starting shape index per 15-min slot so all 4 sizes get even coverage
    fallback_idx = int(time.time() // 900) % len(FALLBACK_ROTATION)
    last_launch_mono = start_mono - min_launch_cooldown
    sensor_count_since_launch = polls_per_fallback - 1  # Fire first direct probe after 1st sensor poll
    cycle = 0
    clean_launches = 0

    while time.monotonic() < deadline:
        sensor_status, avail_shape = poll_capacity_sensor(compute, cfg["compartment_id"], cfg["ad"])
        sensor_count_since_launch += 1

        if sensor_status == "RATE_LIMITED":
            sensor_min = min(30, sensor_min + 5)
            sensor_max = sensor_min + 4
            log(f"Capacity sensor hit HTTP 429; widening sensor interval to {sensor_min}-{sensor_max}s and sleeping 60s...")
            time.sleep(min(60, max(1, deadline - time.monotonic())))
            continue

        target_shape = None
        trigger_reason = None

        if sensor_status == "AVAILABLE" and avail_shape:
            target_shape = avail_shape
            trigger_reason = "SENSOR-STRIKE"
            elapsed = time.monotonic() - last_launch_mono
            if elapsed < min_launch_cooldown:
                wait_rem = int(min_launch_cooldown - elapsed) + 1
                log(f"SENSOR DETECTED AVAILABLE [{target_shape}]! Waiting {wait_rem}s for launch token refill...")
                time.sleep(wait_rem)
                recheck_status, recheck_shape = poll_capacity_sensor(compute, cfg["compartment_id"], cfg["ad"])
                if recheck_status == "AVAILABLE" and recheck_shape:
                    target_shape = recheck_shape
            else:
                log(f"SENSOR DETECTED AVAILABLE [{target_shape}]! Firing instant strike (<1s)...")
        elif sensor_count_since_launch >= polls_per_fallback:
            elapsed = time.monotonic() - last_launch_mono
            if elapsed >= min_launch_cooldown:
                target_shape = FALLBACK_ROTATION[fallback_idx % len(FALLBACK_ROTATION)]
                fallback_idx += 1
                trigger_reason = f"fallback+{sensor_count_since_launch}polls"

        if target_shape:
            cycle += 1
            pre = check_no_active_instance(compute, vnet, cfg["compartment_id"])
            if pre == "EXISTS":
                return 0
            if pre == "FATAL_ERROR":
                return 1
            if pre == "TRANSIENT_ERROR":
                time.sleep(20)
                continue
            if pre == "RATE_LIMITED":
                log(f"Cycle #{cycle} [{target_shape} pre-check]: HTTP 429 listing instances; sleeping 90s...")
                time.sleep(min(90, max(1, deadline - time.monotonic())))
                continue

            last_launch_mono = time.monotonic()
            sensor_count_since_launch = 0
            res = attempt_launch(compute, vnet, cfg, cycle, target_shape, trigger_reason)
            if res == "SUCCEEDED":
                return 0
            if res == "FATAL_ERROR":
                return 1
            if res == "RATE_LIMITED":
                min_launch_cooldown = min(180, min_launch_cooldown + 15)
                clean_launches = 0
                log(f"Cycle #{cycle} [{target_shape}]: HTTP 429. Backing off 180s (cooldown -> {min_launch_cooldown}s)...")
                time.sleep(min(180, max(1, deadline - time.monotonic())))
                last_launch_mono = time.monotonic()
                continue

            clean_launches += 1
            if clean_launches >= 5 and min_launch_cooldown > 98:
                min_launch_cooldown = max(98, min_launch_cooldown - 5)
                clean_launches = 0

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(random.randint(sensor_min, sensor_max), remaining))

    log(f"Completed scheduled window cleanly ({cycle} direct launch probes + capacity sensor polls). Next cron run will resume.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
