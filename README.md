# OCI Always Free A1 Recovery Sniper

Hardened, ToS-compliant recovery sniper that watches OCI `VM.Standard.A1.Flex` capacity in `me-riyadh-1` across all Always Free shapes (`2/12`, `1/6`, `1/4`, `1/2`, and last-resort rescue tier `1/1`), launches strictly from your **preserved 160 GB boot volume** (never deleting or overwriting data), and injects an `8 GB` early-boot `/swapfile` via `cloud-init`.

## Execution Modes

1. **Cloudflare Workers Free (24/7 Cloud Cron — Primary):**
   - Located in [`cloudflare-worker/`](cloudflare-worker/).
   - Runs every 1 minute (`* * * * *`) via a Cron Trigger (well within Cloudflare's free tier limits).
   - Uses native Web Crypto (`RSASSA-PKCS1-v1_5` / `SHA-256`) for OCI HTTP Signature v1, KV (`SNIPER_STATE`) for duplicate-launch prevention and `429` backoff, and encrypted Worker Secrets.
   - Structured logs & traces enabled via Workers Observability.
2. **Local Windows Background Runner (Hybrid + Desktop Toast Alerts):**
   - Run `.\setup_local_task.ps1` once to create `.venv`, generate gitignored `.env.local` from `~/.oci/config` + `oci` CLI, and register the `OCI-A1-Recovery-Sniper` scheduled task (runs hidden at logon with single-instance mutex).
   - Checks capacity every `20–25s`, logs to `logs/sniper.log`, tracks state in `logs/status.json`, and fires a **Windows Desktop Toast notification + sound** showing your Public IP when a VM launches (including if Cloudflare launched it overnight).
   - Manage with `.\setup_local_task.ps1 -Status` or `.\setup_local_task.ps1 -Uninstall`.
3. **GitHub Actions (Manual Fallback Only):**
   - Scheduled cron and 24/7 self-chaining have been removed to comply with GitHub Actions Acceptable Use Policy.
   - `.github/workflows/oci-sniper.yml` remains available for occasional manual 15-minute `workflow_dispatch` runs.

## Security & Public Repo Hygiene

All OCI OCIDs, SSH keys, API private keys, `.venv/`, `.env.local`, `.dev.vars`, `wrangler.local.jsonc`, and `logs/` are gitignored and stored only locally or in encrypted Cloudflare Worker / GitHub Actions secrets.
