# OCI Always Free A1 Recovery Sniper

Automated GitHub Actions workflow that monitors OCI `VM.Standard.A1.Flex` capacity every `13–17s` via `create_compute_capacity_report` across Always Free sizes (`2/12`, `1/6`, `1/4`, `1/2`), fires an immediate `launch_instance` against a preserved boot volume when capacity opens (plus periodic direct fallback probes), injects an `8 GB` early-boot swapfile via `cloud-init`, opens a notification GitHub Issue on success, and automatically disables itself.

All OCI identifiers, SSH public keys, and private API keys are stored exclusively in encrypted GitHub Actions Secrets (`OCI_USER_OCID`, `OCI_FINGERPRINT`, `OCI_TENANCY_OCID`, `OCI_REGION`, `OCI_PRIVATE_KEY_PEM`, `OCI_AD`, `OCI_BOOT_VOLUME_OCID`, `OCI_SUBNET_OCID`, `OCI_SSH_AUTHORIZED_KEYS`).
