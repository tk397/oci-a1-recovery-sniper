import { buildOciSignedHeaders, type OciAuthConfig } from "./oci-signer";

export interface Env {
  SNIPER_STATE: KVNamespace;
  OCI_USER_OCID: string;
  OCI_FINGERPRINT: string;
  OCI_TENANCY_OCID: string;
  OCI_REGION: string;
  OCI_PRIVATE_KEY_PEM: string;
  OCI_AD: string;
  OCI_BOOT_VOLUME_OCID: string;
  OCI_SUBNET_OCID: string;
  OCI_SSH_AUTHORIZED_KEYS: string;
  STATUS_TOKEN: string;
  DISPLAY_NAME?: string;
}

export interface ShapeSpec {
  label: string;
  ocpus: number;
  memoryInGBs: number;
}

export interface LaunchedState {
  launched: true;
  source: "launch" | "existing";
  shape: string;
  instanceId: string;
  launchedAt: string;
}

export interface RunSummary {
  launched?: boolean;
  skipped?: boolean;
  reason?: string;
  sensorStatus?: string;
  targetShape?: string | null;
  triggerReason?: string | null;
  launchStatus?: string | null;
  httpStatus?: number | null;
  rateLimitUntil?: number | null;
  timestamp: string;
}

export interface SniperStats {
  startedAt: string;
  totalTicks: number;
  capacityChecks: number;
  launchAttempts: number;
  rateLimits: number;
  sensorHits: number;
  lastLaunchAttemptAt: string | null;
  lastLaunchShape: string | null;
  lastLaunchStatus: string | null;
}

export const SHAPES: Record<string, ShapeSpec> = {
  "2/12": { label: "2/12", ocpus: 2, memoryInGBs: 12 },
  "1/6": { label: "1/6", ocpus: 1, memoryInGBs: 6 },
  "1/4": { label: "1/4", ocpus: 1, memoryInGBs: 4 },
  "1/2": { label: "1/2", ocpus: 1, memoryInGBs: 2 },
  "1/1": { label: "1/1", ocpus: 1, memoryInGBs: 1 },
};

export const PRIORITY_ORDER = ["2/12", "1/6", "1/4", "1/2", "1/1"] as const;
export const FALLBACK_ROTATION = ["2/12", "1/6", "2/12", "1/6", "1/4", "1/2", "1/1"] as const;

export const CLOUD_INIT_SWAP_YAML = `#cloud-config
swap:
  filename: /swapfile
  size: 8G
  maxsize: 8G
bootcmd:
  - [ sh, -c, "if [ ! -f /swapfile ]; then fallocate -l 8G /swapfile && chmod 600 /swapfile && mkswap /swapfile; fi; swapon /swapfile || true" ]
`;

function toBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function selectAvailableShape(availMap: Record<string, string>): string | null {
  for (const label of PRIORITY_ORDER) {
    if (availMap[label] === "AVAILABLE") {
      return label;
    }
  }
  return null;
}

function getOciAuth(env: Env): OciAuthConfig {
  return {
    tenancy: env.OCI_TENANCY_OCID.trim(),
    user: env.OCI_USER_OCID.trim(),
    fingerprint: env.OCI_FINGERPRINT.trim(),
    privateKeyPem: env.OCI_PRIVATE_KEY_PEM.trim(),
  };
}

function getComputeBaseUrl(region: string): string {
  return `https://iaas.${region.trim()}.oraclecloud.com/20160918`;
}

async function ociRequest(
  auth: OciAuthConfig,
  method: "GET" | "POST",
  url: string,
  body?: unknown,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  const serialized = body !== undefined ? JSON.stringify(body) : undefined;
  const headers = await buildOciSignedHeaders(auth, method, url, serialized);
  return fetchFn(url, {
    method,
    headers,
    body: serialized,
  });
}

async function safeJson<T>(res: Response): Promise<T | null> {
  try {
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

export interface CombinedState {
  launched: LaunchedState | null;
  rateLimitUntil: number | null;
  lastSavedBucket?: number | null;
  stats: SniperStats;
  lastRun: RunSummary | null;
  recentRuns: RunSummary[];
}

const STATE_KEY = "sniper_state";
// Flush telemetry to KV every 20 minutes during quiet OUT_OF_CAPACITY stretches (~72 writes/day = 7.2% of free cap).
// Important events (VM launched, sensor AVAILABLE hit, HTTP 429, unexpected HTTP error) always flush immediately.
const KV_CHECKPOINT_MINUTES = 20;

async function loadState(kv: KVNamespace, nowIso: string): Promise<CombinedState> {
  const combined = await kv.get<CombinedState>(STATE_KEY, "json");
  if (combined) {
    return combined;
  }

  // One-time migration fallback from legacy multi-key layout
  const [launched, lastRun, stats, recentRuns, rateLimitUntilRaw] = await Promise.all([
    kv.get<LaunchedState>("launched", "json"),
    kv.get<RunSummary>("last_run", "json"),
    kv.get<SniperStats>("stats", "json"),
    kv.get<RunSummary[]>("recent_runs", "json"),
    kv.get("rate_limit_until"),
  ]);

  return {
    launched: launched ?? null,
    rateLimitUntil: rateLimitUntilRaw ? Number(rateLimitUntilRaw) : null,
    stats: stats ?? {
      startedAt: nowIso,
      totalTicks: 0,
      capacityChecks: 0,
      launchAttempts: 0,
      rateLimits: 0,
      sensorHits: 0,
      lastLaunchAttemptAt: null,
      lastLaunchShape: null,
      lastLaunchStatus: null,
    },
    lastRun: lastRun ?? null,
    recentRuns: recentRuns ?? [],
  };
}

function applyTelemetry(
  state: CombinedState,
  summary: RunSummary,
  currentBucket: number,
  deltas: {
    capacityCheck?: boolean;
    launchAttempt?: boolean;
    rateLimit?: boolean;
    sensorHit?: boolean;
  }
): void {
  // Account for any quiet ticks/4m probes that ran without writing to KV since lastSavedBucket
  const prevBucket = state.lastSavedBucket;
  if (typeof prevBucket === "number" && currentBucket > prevBucket && currentBucket - prevBucket <= 120) {
    const missedTicks = currentBucket - prevBucket - 1;
    if (missedTicks > 0) {
      let missedProbes = 0;
      for (let b = prevBucket + 1; b < currentBucket; b++) {
        if (b % 4 === 0) missedProbes += 1;
      }
      state.stats.totalTicks += missedTicks;
      state.stats.capacityChecks += missedTicks;
      state.stats.launchAttempts += missedProbes;
    }
  }

  state.lastSavedBucket = currentBucket;
  state.stats.totalTicks += 1;
  if (deltas.capacityCheck) state.stats.capacityChecks += 1;
  if (deltas.launchAttempt) {
    state.stats.launchAttempts += 1;
    state.stats.lastLaunchAttemptAt = summary.timestamp;
    state.stats.lastLaunchShape = summary.targetShape ?? null;
    state.stats.lastLaunchStatus = summary.launchStatus ?? null;
  }
  if (deltas.rateLimit) state.stats.rateLimits += 1;
  if (deltas.sensorHit) state.stats.sensorHits += 1;
  state.lastRun = summary;
  state.recentRuns = [summary, ...state.recentRuns].slice(0, 20);
}

async function saveState(kv: KVNamespace, state: CombinedState): Promise<void> {
  try {
    await kv.put(STATE_KEY, JSON.stringify(state));
  } catch (err) {
    // Never allow a KV daily-cap 429 error to crash or block OCI sniping
    console.error(
      JSON.stringify({
        event: "kv_put_error",
        error: err instanceof Error ? err.message : String(err),
      })
    );
  }
}

function isAuthorized(request: Request, url: URL, env: Env): boolean {
  const expectedToken = (env.STATUS_TOKEN ?? "").trim();
  if (!expectedToken) return false;
  const authHeader = request.headers.get("authorization") ?? "";
  if (authHeader === `Bearer ${expectedToken}`) return true;
  const queryToken = url.searchParams.get("token") ?? "";
  return queryToken === expectedToken;
}

function renderDashboardHtml(payload: {
  launched: LaunchedState | null;
  stats: SniperStats | null;
  recentRuns: RunSummary[];
  rateLimitUntil: number | null;
}): string {
  const { launched, stats, recentRuns, rateLimitUntil } = payload;
  const nowMs = Date.now();
  const isBackingOff = Boolean(rateLimitUntil && rateLimitUntil > nowMs);

  let statusTitle = "Monitoring OCI Capacity";
  let statusSubtitle = "Cloudflare Worker runs every 1 minute (24/7, online only — laptop/VPN not needed).";
  let badgeClass = "badge-searching";

  if (launched?.launched) {
    statusTitle = `VM READY (${launched.shape})`;
    statusSubtitle = `Source: ${launched.source} • Launched at ${launched.launchedAt} • Sniper auto-stopped.`;
    badgeClass = "badge-success";
  } else if (isBackingOff && rateLimitUntil) {
    statusTitle = "Rate-Limit Backoff";
    statusSubtitle = `Cooling down until ${new Date(rateLimitUntil).toISOString()}.`;
    badgeClass = "badge-warn";
  }

  const rowsHtml =
    recentRuns.length === 0
      ? `<tr><td colspan="5" class="muted">No cron ticks recorded yet. First check runs within 60 seconds of deploy.</td></tr>`
      : recentRuns
          .map((r) => {
            const time = escapeHtml(r.timestamp.replace("T", " ").replace("Z", " UTC"));
            const sensor = escapeHtml(r.sensorStatus ?? (r.skipped ? `skipped:${r.reason ?? ""}` : "—"));
            const shape = escapeHtml(r.targetShape ?? "—");
            const trigger = escapeHtml(r.triggerReason ?? "—");
            const outcome = escapeHtml(
              r.launchStatus ?? (r.skipped ? r.reason ?? "skipped" : r.httpStatus ? `HTTP ${r.httpStatus}` : "—")
            );
            const rowCls = r.launched ? "row-win" : r.launchStatus === "RATE_LIMITED" ? "row-warn" : "";
            return `<tr class="${rowCls}"><td>${time}</td><td>${sensor}</td><td>${shape}</td><td>${trigger}</td><td>${outcome}</td></tr>`;
          })
          .join("\n");

  const totalTicks = stats?.totalTicks ?? 0;
  const capacityChecks = stats?.capacityChecks ?? 0;
  const launchAttempts = stats?.launchAttempts ?? 0;
  const rateLimits = stats?.rateLimits ?? 0;
  const sensorHits = stats?.sensorHits ?? 0;
  const startedAt = stats?.startedAt ? escapeHtml(stats.startedAt.replace("T", " ").replace("Z", " UTC")) : "—";
  const lastCheck = recentRuns[0]?.timestamp
    ? escapeHtml(recentRuns[0].timestamp.replace("T", " ").replace("Z", " UTC"))
    : "—";
  const lastLaunchInfo =
    stats?.lastLaunchAttemptAt && stats?.lastLaunchShape
      ? `${escapeHtml(stats.lastLaunchShape)} • ${escapeHtml(stats.lastLaunchStatus ?? "—")}`
      : "None yet";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="refresh" content="30" />
  <title>OCI A1 Recovery Sniper</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px 14px 40px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b1020;
      color: #e5e7eb;
    }
    .wrap { max-width: 820px; margin: 0 auto; }
    .hero {
      padding: 18px 20px;
      border-radius: 14px;
      margin-bottom: 16px;
      border: 1px solid #24304d;
      background: #131b31;
    }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      margin-bottom: 8px;
    }
    .badge-searching { background: #1d4ed8; color: #dbeafe; }
    .badge-success { background: #15803d; color: #dcfce7; }
    .badge-warn { background: #b45309; color: #fef3c7; }
    h1 { margin: 0 0 6px; font-size: 22px; }
    .sub { margin: 0; color: #9ca3af; font-size: 13px; line-height: 1.45; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 10px;
      margin-bottom: 16px;
    }
    .card {
      background: #131b31;
      border: 1px solid #24304d;
      border-radius: 12px;
      padding: 12px 14px;
    }
    .label { color: #9ca3af; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
    .val { font-size: 20px; font-weight: 700; margin-top: 4px; color: #f9fafb; }
    .val-sm { font-size: 13px; font-weight: 600; margin-top: 6px; color: #f3f4f6; }
    .table-box {
      background: #131b31;
      border: 1px solid #24304d;
      border-radius: 12px;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th, td { padding: 9px 10px; text-align: left; border-bottom: 1px solid #1e293b; white-space: nowrap; }
    th { color: #9ca3af; font-weight: 600; font-size: 11px; text-transform: uppercase; }
    tr:last-child td { border-bottom: none; }
    .row-win td { background: rgba(21, 128, 61, 0.25); color: #bbf7d0; font-weight: 600; }
    .row-warn td { background: rgba(180, 83, 9, 0.2); color: #fde68a; }
    .muted { color: #9ca3af; text-align: center; padding: 18px; }
    .foot { margin-top: 12px; font-size: 11.5px; color: #6b7280; text-align: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <span class="badge ${badgeClass}">${escapeHtml(launched?.launched ? "Launched" : isBackingOff ? "Backoff" : "Live 24/7")}</span>
      <h1>${escapeHtml(statusTitle)}</h1>
      <p class="sub">${escapeHtml(statusSubtitle)}</p>
    </div>

    <div class="grid">
      <div class="card"><div class="label">Total Ticks</div><div class="val">${totalTicks}</div></div>
      <div class="card"><div class="label">Capacity Checks</div><div class="val">${capacityChecks}</div></div>
      <div class="card"><div class="label">Launch Probes</div><div class="val">${launchAttempts}</div></div>
      <div class="card"><div class="label">Sensor Hits</div><div class="val">${sensorHits}</div></div>
      <div class="card"><div class="label">429 Rate Limits</div><div class="val">${rateLimits}</div></div>
      <div class="card"><div class="label">Last Launch Probe</div><div class="val-sm">${lastLaunchInfo}</div></div>
    </div>

    <div class="table-box">
      <table>
        <thead>
          <tr><th>Time</th><th>Sensor (2/12 → 1/1)</th><th>Shape</th><th>Trigger</th><th>Result</th></tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>
    </div>

    <p class="foot">Started: ${startedAt} • Last Checkpoint: ${lastCheck} • 1m sensor / 4m launch / 20m KV sync (~72 writes/day) • Instant update on launch</p>
  </div>
</body>
</html>`;
}

export async function runScheduledTick(
  scheduledTimeMs: number,
  env: Env,
  fetchFn: typeof fetch = fetch
): Promise<RunSummary> {
  const nowIso = new Date().toISOString();
  const minuteBucket = Math.floor(scheduledTimeMs / 60_000);
  const state = await loadState(env.SNIPER_STATE, nowIso);

  // 1. Short-circuit immediately if a VM was already launched
  if (state.launched?.launched) {
    const summary: RunSummary = {
      launched: true,
      skipped: true,
      reason: "already_launched",
      targetShape: state.launched.shape,
      timestamp: nowIso,
    };
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  // 2. Respect rate-limit backoff window (do not burn a KV write while skipping)
  if (state.rateLimitUntil && Number.isFinite(state.rateLimitUntil) && state.rateLimitUntil > Date.now()) {
    const summary: RunSummary = {
      skipped: true,
      reason: "rate_limit_backoff",
      rateLimitUntil: state.rateLimitUntil,
      timestamp: nowIso,
    };
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  const auth = getOciAuth(env);
  const baseUrl = getComputeBaseUrl(env.OCI_REGION);
  const compartmentId = env.OCI_TENANCY_OCID.trim();

  // 3. Poll capacity report for all 5 shapes
  const capBody = {
    availabilityDomain: env.OCI_AD.trim(),
    compartmentId,
    shapeAvailabilities: PRIORITY_ORDER.map((label) => ({
      instanceShape: "VM.Standard.A1.Flex",
      instanceShapeConfig: {
        ocpus: SHAPES[label].ocpus,
        memoryInGBs: SHAPES[label].memoryInGBs,
      },
    })),
  };

  let sensorStatus = "OUT_OF_CAPACITY";
  let availableShape: string | null = null;
  let capHttpStatus = 0;

  try {
    const capRes = await ociRequest(auth, "POST", `${baseUrl}/computeCapacityReports`, capBody, fetchFn);
    capHttpStatus = capRes.status;
    if (capRes.status === 429) {
      const until = Date.now() + 180_000;
      state.rateLimitUntil = until;
      const summary: RunSummary = {
        sensorStatus: "RATE_LIMITED",
        httpStatus: 429,
        rateLimitUntil: until,
        timestamp: nowIso,
      };
      applyTelemetry(state, summary, minuteBucket, { capacityCheck: true, rateLimit: true });
      await saveState(env.SNIPER_STATE, state);
      console.log(JSON.stringify({ event: "tick", ...summary }));
      return summary;
    }
    if (!capRes.ok) {
      sensorStatus = `HTTP_${capRes.status}`;
    } else {
      const capJson = await safeJson<{
        shapeAvailabilities?: Array<{
          availabilityStatus?: string;
          instanceShapeConfig?: { ocpus?: number; memoryInGBs?: number };
        }>;
      }>(capRes);
      const availMap: Record<string, string> = {};
      for (const item of capJson?.shapeAvailabilities ?? []) {
        const sc = item.instanceShapeConfig;
        if (sc && typeof sc.ocpus === "number" && typeof sc.memoryInGBs === "number") {
          availMap[`${Math.trunc(sc.ocpus)}/${Math.trunc(sc.memoryInGBs)}`] = item.availabilityStatus ?? "";
        }
      }
      availableShape = selectAvailableShape(availMap);
      if (availableShape) {
        sensorStatus = "AVAILABLE";
      }
    }
  } catch (err) {
    sensorStatus = `ERROR_${err instanceof Error ? err.name : "UNKNOWN"}`;
  }

  // 4. Decide whether to fire LaunchInstance (instant strike or every 4th minute fallback)
  // Using 4-min fallback keeps KV writes at ~360/day (36% of Cloudflare's 1,000/day free cap)
  let targetShape: string | null = null;
  let triggerReason: string | null = null;
  const sensorHit = sensorStatus === "AVAILABLE" && Boolean(availableShape);

  if (sensorHit && availableShape) {
    targetShape = availableShape;
    triggerReason = "SENSOR-STRIKE";
  } else if (minuteBucket % 4 === 0) {
    const rotIdx = Math.floor(minuteBucket / 4) % FALLBACK_ROTATION.length;
    targetShape = FALLBACK_ROTATION[rotIdx];
    triggerReason = "fallback-4m";
  }

  if (!targetShape) {
    const summary: RunSummary = {
      sensorStatus,
      targetShape: null,
      triggerReason: null,
      launchStatus: null,
      httpStatus: capHttpStatus || null,
      timestamp: nowIso,
    };
    // Skip KV write on quiet OUT_OF_CAPACITY ticks to stay well under the 1,000 writes/day free cap
    if (sensorStatus !== "OUT_OF_CAPACITY") {
      applyTelemetry(state, summary, minuteBucket, { capacityCheck: true, sensorHit });
      await saveState(env.SNIPER_STATE, state);
    }
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  // 5. Duplicate-instance guard before LaunchInstance
  const listUrl = `${baseUrl}/instances?compartmentId=${encodeURIComponent(compartmentId)}`;
  const listRes = await ociRequest(auth, "GET", listUrl, undefined, fetchFn);
  if (listRes.status === 429) {
    const until = Date.now() + 180_000;
    state.rateLimitUntil = until;
    const summary: RunSummary = {
      sensorStatus,
      targetShape,
      triggerReason,
      launchStatus: "PRECHECK_RATE_LIMITED",
      httpStatus: 429,
      rateLimitUntil: until,
      timestamp: nowIso,
    };
    applyTelemetry(state, summary, minuteBucket, { capacityCheck: true, rateLimit: true, sensorHit });
    await saveState(env.SNIPER_STATE, state);
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }
  if (!listRes.ok) {
    const summary: RunSummary = {
      sensorStatus,
      targetShape,
      triggerReason,
      launchStatus: `PRECHECK_HTTP_${listRes.status}`,
      httpStatus: listRes.status,
      timestamp: nowIso,
    };
    applyTelemetry(state, summary, minuteBucket, { capacityCheck: true, sensorHit });
    await saveState(env.SNIPER_STATE, state);
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  const instances =
    (await safeJson<
      Array<{ id?: string; lifecycleState?: string; shapeConfig?: { ocpus?: number; memoryInGBs?: number } }>
    >(listRes)) ?? [];
  const active = instances.find((i) => i.lifecycleState !== "TERMINATED" && i.lifecycleState !== "TERMINATING");
  if (active && active.id) {
    const sc = active.shapeConfig;
    const lbl = sc?.ocpus && sc?.memoryInGBs ? `existing-${Math.trunc(sc.ocpus)}/${Math.trunc(sc.memoryInGBs)}` : "existing";
    state.launched = {
      launched: true,
      source: "existing",
      shape: lbl,
      instanceId: active.id,
      launchedAt: nowIso,
    };
    state.rateLimitUntil = null;
    const summary: RunSummary = {
      launched: true,
      sensorStatus,
      targetShape: lbl,
      triggerReason: "existing_detected",
      launchStatus: "EXISTS",
      httpStatus: 200,
      timestamp: nowIso,
    };
    applyTelemetry(state, summary, minuteBucket, { capacityCheck: true, sensorHit });
    await saveState(env.SNIPER_STATE, state);
    console.log(JSON.stringify({ event: "launched", ...summary }));
    return summary;
  }

  // 6. Attempt LaunchInstance strictly from preserved boot volume
  const spec = SHAPES[targetShape];
  const launchBody = {
    availabilityDomain: env.OCI_AD.trim(),
    compartmentId,
    displayName: (env.DISPLAY_NAME ?? "jsmo-a1").trim(),
    shape: "VM.Standard.A1.Flex",
    shapeConfig: {
      ocpus: spec.ocpus,
      memoryInGBs: spec.memoryInGBs,
    },
    sourceDetails: {
      sourceType: "bootVolume",
      bootVolumeId: env.OCI_BOOT_VOLUME_OCID.trim(),
    },
    createVnicDetails: {
      subnetId: env.OCI_SUBNET_OCID.trim(),
      assignPublicIp: true,
    },
    isPvEncryptionInTransitEnabled: true,
    launchOptions: {
      bootVolumeType: "PARAVIRTUALIZED",
      firmware: "UEFI_64",
      isConsistentVolumeNamingEnabled: true,
      isPvEncryptionInTransitEnabled: true,
      networkType: "PARAVIRTUALIZED",
      remoteDataVolumeType: "PARAVIRTUALIZED",
    },
    metadata: {
      ssh_authorized_keys: env.OCI_SSH_AUTHORIZED_KEYS.replace(/\\n/g, "\n").trim(),
      user_data: toBase64Utf8(CLOUD_INIT_SWAP_YAML),
    },
  };

  const launchRes = await ociRequest(auth, "POST", `${baseUrl}/instances`, launchBody, fetchFn);
  if (launchRes.ok) {
    const inst = await safeJson<{ id?: string; lifecycleState?: string }>(launchRes);
    state.launched = {
      launched: true,
      source: "launch",
      shape: targetShape,
      instanceId: inst?.id ?? "unknown",
      launchedAt: nowIso,
    };
    state.rateLimitUntil = null;
    const summary: RunSummary = {
      launched: true,
      sensorStatus,
      targetShape,
      triggerReason,
      launchStatus: "SUCCEEDED",
      httpStatus: launchRes.status,
      timestamp: nowIso,
    };
    applyTelemetry(state, summary, minuteBucket, { capacityCheck: true, launchAttempt: true, sensorHit });
    await saveState(env.SNIPER_STATE, state);
    console.log(JSON.stringify({ event: "launched", ...summary }));
    return summary;
  }

  const errPayload = await safeJson<{ code?: string; message?: string }>(launchRes);
  const msg = errPayload?.message ?? "";
  let launchStatus = `HTTP_${launchRes.status}`;
  let newRateLimitUntil: number | null = null;
  let rateLimited = false;

  if (msg.includes("Out of host capacity") || msg.includes("Out of capacity")) {
    launchStatus = "OUT_OF_CAPACITY";
  } else if (launchRes.status === 429 || errPayload?.code === "TooManyRequests") {
    launchStatus = "RATE_LIMITED";
    rateLimited = true;
    newRateLimitUntil = Date.now() + 180_000;
    state.rateLimitUntil = newRateLimitUntil;
  } else if (errPayload?.code) {
    launchStatus = `${errPayload.code}:${launchRes.status}`;
  }

  if (!rateLimited) {
    state.rateLimitUntil = null;
  }

  const summary: RunSummary = {
    launched: false,
    sensorStatus,
    targetShape,
    triggerReason,
    launchStatus,
    httpStatus: launchRes.status,
    rateLimitUntil: newRateLimitUntil,
    timestamp: nowIso,
  };
  const shouldFlushKv =
    sensorHit ||
    rateLimited ||
    launchStatus !== "OUT_OF_CAPACITY" ||
    minuteBucket % KV_CHECKPOINT_MINUTES === 0;

  if (shouldFlushKv) {
    applyTelemetry(state, summary, minuteBucket, {
      capacityCheck: true,
      launchAttempt: true,
      rateLimit: rateLimited,
      sensorHit,
    });
    await saveState(env.SNIPER_STATE, state);
  }
  console.log(JSON.stringify({ event: "tick", ...summary }));
  return summary;
}

export default {
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runScheduledTick(controller.scheduledTime, env));
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "GET" || (url.pathname !== "/status" && url.pathname !== "/dashboard")) {
      return new Response("Not Found", { status: 404 });
    }

    if (!isAuthorized(request, url, env)) {
      return new Response("Not Found", { status: 404 });
    }

    const state = await loadState(env.SNIPER_STATE, new Date().toISOString());

    if (url.pathname === "/dashboard") {
      const html = renderDashboardHtml({
        launched: state.launched,
        stats: state.stats,
        recentRuns: state.recentRuns,
        rateLimitUntil: state.rateLimitUntil,
      });
      return new Response(html, {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    }

    return Response.json(
      {
        launched: Boolean(state.launched?.launched),
        shape: state.launched?.shape ?? null,
        source: state.launched?.source ?? null,
        launchedAt: state.launched?.launchedAt ?? null,
        rateLimitUntil: state.rateLimitUntil,
        stats: state.stats,
        lastRun: state.lastRun,
        recentRuns: state.recentRuns,
      },
      { headers: { "cache-control": "no-store" } }
    );
  },
} satisfies ExportedHandler<Env>;
