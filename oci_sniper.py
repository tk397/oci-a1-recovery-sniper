#!/usr/bin/env python3
"""
OCI Always Free VM.Standard.A1.Flex Capacity-Report-Gated Recovery Sniper.

Supports two execution modes:
1. GitHub Actions (default): reads credentials from encrypted env vars and
   masks sensitive identifiers from public logs.
2. Local Windows/Linux runner (--local): reads OCI auth from ~/.oci/config,
   target OCIDs/settings from .env.local, writes rotating logs + logs/status.json,
   and fires a native Windows desktop toast notification + alert sound on launch.
"""

import argparse
import base64
import json
import logging
import logging.handlers
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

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
    "1/1": (1.0, 1.0),
}
PRIORITY_ORDER = ["2/12", "1/6", "1/4", "1/2", "1/1"]
FALLBACK_ROTATION = ["2/12", "1/6", "2/12", "1/6", "1/4", "1/2", "1/1"]

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_LOG_DIR = REPO_ROOT / "logs"

_logger: logging.Logger | None = None
_is_github_actions = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def setup_logging(log_dir: Path | None = None) -> None:
    global _logger
    logger = logging.getLogger("oci_sniper")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("[%(asctime)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S UTC")
    fmt.converter = time.gmtime

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    logger.addHandler(sh)

    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            log_dir / "sniper.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)

    _logger = logger


def log(msg: str) -> None:
    if _logger is not None:
        _logger.info(msg)
    else:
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
    if val and _is_github_actions:
        print(f"::add-mask::{val}", flush=True)


def write_status_json(status_path: Path | None, data: dict) -> None:
    if status_path is None:
        return
    status_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=False)
    fd, tmp_name = tempfile.mkstemp(prefix=".status_", suffix=".tmp", dir=str(status_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp_name, status_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def send_windows_toast(title: str, body: str) -> bool:
    if sys.platform != "win32":
        return False

    xml_title = _xml_escape(title)
    xml_body = _xml_escape(body)
    ps_script = f"""
$ErrorActionPreference = 'Stop'
try {{
    Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $toastXml = @'
<toast duration="long">
  <visual>
    <binding template="ToastGeneric">
      <text>{xml_title}</text>
      <text>{xml_body}</text>
    </binding>
  </visual>
  <audio src="ms-winsoundevent:Notification.Looping.Alarm2" loop="false" />
</toast>
'@
    $xml.LoadXml($toastXml)
    $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
    $appId = '{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
    try {{ [System.Media.SystemSounds]::Exclamation.Play() }} catch {{}}
    exit 0
}} catch {{
    try {{
        Add-Type -AssemblyName System.Windows.Forms | Out-Null
        [System.Media.SystemSounds]::Exclamation.Play()
        [System.Windows.Forms.MessageBox]::Show("{body.replace('"', "'")}", "{title.replace('"', "'")}") | Out-Null
        exit 0
    }} catch {{
        exit 1
    }}
}}
"""
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return res.returncode == 0
    except Exception as exc:
        log(f"Toast notification error: {type(exc).__name__}")
        return False


def parse_env_file(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
            v = v[1:-1]
        values[k] = v.replace("\\n", "\n")
    return values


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
        "run_duration_sec": int(os.environ.get("RUN_DURATION_SECONDS", "900")),
        "sensor_min": int(os.environ.get("SENSOR_MIN_SECONDS", "13")),
        "sensor_max": int(os.environ.get("SENSOR_MAX_SECONDS", "17")),
        "min_launch_cooldown": int(os.environ.get("MIN_LAUNCH_COOLDOWN", "98")),
        "polls_per_fallback": int(os.environ.get("POLLS_PER_FALLBACK", "10")),
        "local_mode": False,
    }


def load_local_config(env_path: Path | None = None, oci_config_path: str | None = None, profile: str = "DEFAULT") -> dict:
    env_file = env_path or (REPO_ROOT / ".env.local")
    file_vars = parse_env_file(env_file)

    def get_var(key: str, default: str = "") -> str:
        return (os.environ.get(key) or file_vars.get(key) or default).strip()

    cfg_path = oci_config_path or get_var("OCI_CONFIG_FILE", str(Path.home() / ".oci" / "config"))
    oci_cfg = oci.config.from_file(file_location=cfg_path, profile_name=profile)

    required = ["OCI_AD", "OCI_BOOT_VOLUME_OCID", "OCI_SUBNET_OCID", "OCI_SSH_AUTHORIZED_KEYS"]
    missing = [k for k in required if not get_var(k)]
    if missing:
        raise RuntimeError(f"Missing required local config keys in {env_file}: {', '.join(missing)}")

    return {
        "oci_config": oci_cfg,
        "compartment_id": get_var("OCI_COMPARTMENT_OCID", oci_cfg["tenancy"]),
        "ad": get_var("OCI_AD"),
        "boot_volume_id": get_var("OCI_BOOT_VOLUME_OCID"),
        "subnet_id": get_var("OCI_SUBNET_OCID"),
        "ssh_authorized_keys": get_var("OCI_SSH_AUTHORIZED_KEYS"),
        "display_name": get_var("DISPLAY_NAME", "jsmo-a1"),
        "run_duration_sec": int(get_var("RUN_DURATION_SECONDS", "0")),
        "sensor_min": int(get_var("SENSOR_MIN_SECONDS", "20")),
        "sensor_max": int(get_var("SENSOR_MAX_SECONDS", "25")),
        "min_launch_cooldown": int(get_var("MIN_LAUNCH_COOLDOWN", "120")),
        "polls_per_fallback": int(get_var("POLLS_PER_FALLBACK", "6")),
        "local_mode": True,
    }


def select_available_shape(avail_map: dict[str, str]) -> str | None:
    for pref in PRIORITY_ORDER:
        if avail_map.get(pref) == "AVAILABLE":
            return pref
    return None


def wait_for_running_and_port22(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    compartment_id: str,
    instance_id: str,
    shape_label: str,
    local_mode: bool = False,
    status_path: Path | None = None,
    status_data: dict | None = None,
) -> dict:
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
        if local_mode:
            log(f"Post-launch [{shape_label}]: Public IP = {pub_ip}. Checking TCP/22...")
        else:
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

    result = {
        "instance_id": instance_id,
        "shape": shape_label,
        "lifecycle_state": state,
        "public_ip": pub_ip,
        "ssh_port_open": ssh_open,
    }

    if status_data is not None:
        status_data.update(
            {
                "state": "LAUNCHED",
                "last_result": "SUCCEEDED",
                "last_poll_at": _utc_now_iso(),
                "instance_id": instance_id,
                "shape": shape_label,
                "lifecycle_state": state,
                "public_ip": pub_ip,
                "ssh_port_open": ssh_open,
            }
        )
        write_status_json(status_path, status_data)

    if local_mode:
        ip_text = pub_ip or "pending (check OCI Console)"
        ssh_text = "open" if ssh_open else "not yet open"
        notified = send_windows_toast(
            f"OCI VM Ready ({shape_label})",
            f"IP: {ip_text} | SSH/22: {ssh_text} | State: {state}",
        )
        log(f"Windows toast notification sent = {notified}")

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
    return result


def check_no_active_instance(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    compartment_id: str,
    local_mode: bool = False,
    status_path: Path | None = None,
    status_data: dict | None = None,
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
        wait_for_running_and_port22(
            compute,
            vnet,
            compartment_id,
            inst.id,
            lbl,
            local_mode=local_mode,
            status_path=status_path,
            status_data=status_data,
        )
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

    chosen = select_available_shape(avail_map)
    if chosen:
        return ("AVAILABLE", chosen)

    return ("OUT_OF_CAPACITY", None)


def attempt_launch(
    compute: oci.core.ComputeClient,
    vnet: oci.core.VirtualNetworkClient,
    cfg: dict,
    cycle: int,
    shape_label: str,
    trigger_reason: str,
    status_path: Path | None = None,
    status_data: dict | None = None,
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
        wait_for_running_and_port22(
            compute,
            vnet,
            cfg["compartment_id"],
            inst.id,
            shape_label,
            local_mode=cfg["local_mode"],
            status_path=status_path,
            status_data=status_data,
        )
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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="OCI Always Free A1 Recovery Sniper")
    parser.add_argument("--local", action="store_true", help="Run locally using ~/.oci/config and .env.local")
    parser.add_argument("--env-file", type=Path, default=None, help="Path to local env file (default: .env.local)")
    parser.add_argument("--duration", type=int, default=None, help="Override run duration seconds (0 = infinite)")
    parser.add_argument("--dry-run", action="store_true", help="Verify auth + capacity report only; never launch")
    parser.add_argument("--test-toast", action="store_true", help="Show a test Windows toast notification and exit")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    log_dir = DEFAULT_LOG_DIR if args.local else None
    status_path = (log_dir / "status.json") if log_dir is not None else None
    setup_logging(log_dir)

    if args.test_toast:
        ok = send_windows_toast(
            "OCI Sniper Test Notification",
            "Desktop toast alerts are configured and working.",
        )
        log(f"Test toast result = {ok}")
        return 0 if ok else 1

    cfg = load_local_config(env_path=args.env_file) if args.local else load_env_config()
    if args.duration is not None:
        cfg["run_duration_sec"] = args.duration

    oci.config.validate_config(cfg["oci_config"])

    compute = oci.core.ComputeClient(cfg["oci_config"])
    vnet = oci.core.VirtualNetworkClient(cfg["oci_config"])

    status_data: dict = {
        "state": "STARTING",
        "mode": "local" if cfg["local_mode"] else "github",
        "started_at": _utc_now_iso(),
        "last_poll_at": None,
        "sensor_polls": 0,
        "launch_attempts": 0,
        "rate_limits": 0,
        "last_result": "STARTING",
        "instance_id": None,
        "shape": None,
        "public_ip": None,
        "ssh_port_open": False,
    }
    write_status_json(status_path, status_data)

    if args.dry_run:
        log(f"Dry-run check against AD={cfg['ad']} shapes={PRIORITY_ORDER}...")
        init_status = check_no_active_instance(
            compute, vnet, cfg["compartment_id"], local_mode=False
        )
        if init_status == "FATAL_ERROR":
            return 1
        sensor_status, avail_shape = poll_capacity_sensor(compute, cfg["compartment_id"], cfg["ad"])
        status_data.update(
            {
                "state": "DRY_RUN_DONE",
                "sensor_polls": 1,
                "last_poll_at": _utc_now_iso(),
                "last_result": f"{sensor_status}:{avail_shape or 'none'}",
            }
        )
        write_status_json(status_path, status_data)
        log(f"Dry-run OK: instances={init_status}, sensor={sensor_status}, available_shape={avail_shape}")
        return 0

    start_mono = time.monotonic()
    infinite = cfg["run_duration_sec"] <= 0
    deadline = float("inf") if infinite else (start_mono + cfg["run_duration_sec"])

    dur_label = "continuous" if infinite else f"{cfg['run_duration_sec']}s"
    log(
        f"Starting Capacity-Report-Gated Always Free Sniper "
        f"(mode={'local' if cfg['local_mode'] else 'github'}, duration={dur_label}, shapes={PRIORITY_ORDER})..."
    )

    init_status = check_no_active_instance(
        compute,
        vnet,
        cfg["compartment_id"],
        local_mode=cfg["local_mode"],
        status_path=status_path,
        status_data=status_data,
    )
    if init_status == "EXISTS":
        return 0
    if init_status == "FATAL_ERROR":
        status_data.update({"state": "ERROR", "last_result": "FATAL_INIT_ERROR"})
        write_status_json(status_path, status_data)
        return 1

    sensor_min = cfg["sensor_min"]
    sensor_max = cfg["sensor_max"]
    min_launch_cooldown = cfg["min_launch_cooldown"]
    polls_per_fallback = cfg["polls_per_fallback"]

    status_data["state"] = "RUNNING"
    write_status_json(status_path, status_data)

    # Vary starting shape index per 15-min slot so all 5 sizes get even coverage
    fallback_idx = int(time.time() // 900) % len(FALLBACK_ROTATION)
    last_launch_mono = start_mono - min_launch_cooldown
    sensor_count_since_launch = polls_per_fallback - 1
    cycle = 0
    clean_launches = 0

    while time.monotonic() < deadline:
        sensor_status, avail_shape = poll_capacity_sensor(compute, cfg["compartment_id"], cfg["ad"])
        sensor_count_since_launch += 1
        status_data["sensor_polls"] += 1
        status_data["last_poll_at"] = _utc_now_iso()
        status_data["last_result"] = f"sensor:{sensor_status}"

        if sensor_status == "RATE_LIMITED":
            status_data["rate_limits"] += 1
            sensor_min = min(45, sensor_min + 5)
            sensor_max = sensor_min + 5
            write_status_json(status_path, status_data)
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
            pre = check_no_active_instance(
                compute,
                vnet,
                cfg["compartment_id"],
                local_mode=cfg["local_mode"],
                status_path=status_path,
                status_data=status_data,
            )
            if pre == "EXISTS":
                return 0
            if pre == "FATAL_ERROR":
                status_data.update({"state": "ERROR", "last_result": "FATAL_PRECHECK_ERROR"})
                write_status_json(status_path, status_data)
                return 1
            if pre == "TRANSIENT_ERROR":
                time.sleep(20)
                continue
            if pre == "RATE_LIMITED":
                status_data["rate_limits"] += 1
                write_status_json(status_path, status_data)
                log(f"Cycle #{cycle} [{target_shape} pre-check]: HTTP 429 listing instances; sleeping 90s...")
                time.sleep(min(90, max(1, deadline - time.monotonic())))
                continue

            last_launch_mono = time.monotonic()
            sensor_count_since_launch = 0
            status_data["launch_attempts"] += 1
            res = attempt_launch(
                compute,
                vnet,
                cfg,
                cycle,
                target_shape,
                trigger_reason,
                status_path=status_path,
                status_data=status_data,
            )
            status_data["last_result"] = f"launch[{target_shape}]:{res}"
            status_data["last_poll_at"] = _utc_now_iso()
            write_status_json(status_path, status_data)

            if res == "SUCCEEDED":
                return 0
            if res == "FATAL_ERROR":
                status_data["state"] = "ERROR"
                write_status_json(status_path, status_data)
                return 1
            if res == "RATE_LIMITED":
                status_data["rate_limits"] += 1
                min_launch_cooldown = min(240, min_launch_cooldown + 15)
                clean_launches = 0
                write_status_json(status_path, status_data)
                log(f"Cycle #{cycle} [{target_shape}]: HTTP 429. Backing off 180s (cooldown -> {min_launch_cooldown}s)...")
                time.sleep(min(180, max(1, deadline - time.monotonic())))
                last_launch_mono = time.monotonic()
                continue

            clean_launches += 1
            if clean_launches >= 5 and min_launch_cooldown > cfg["min_launch_cooldown"]:
                min_launch_cooldown = max(cfg["min_launch_cooldown"], min_launch_cooldown - 5)
                clean_launches = 0
        else:
            write_status_json(status_path, status_data)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(random.randint(sensor_min, sensor_max), remaining))

    status_data.update({"state": "COMPLETED", "last_poll_at": _utc_now_iso()})
    write_status_json(status_path, status_data)
    log(f"Completed scheduled window cleanly ({cycle} direct launch probes + capacity sensor polls).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
