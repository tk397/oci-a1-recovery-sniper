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

export async function runScheduledTick(
  scheduledTimeMs: number,
  env: Env,
  fetchFn: typeof fetch = fetch
): Promise<RunSummary> {
  const nowIso = new Date().toISOString();

  // 1. Short-circuit immediately if a VM was already launched
  const launched = await env.SNIPER_STATE.get<LaunchedState>("launched", "json");
  if (launched?.launched) {
    const summary: RunSummary = {
      launched: true,
      skipped: true,
      reason: "already_launched",
      targetShape: launched.shape,
      timestamp: nowIso,
    };
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  // 2. Respect rate-limit backoff window
  const rateLimitUntilRaw = await env.SNIPER_STATE.get("rate_limit_until");
  const rateLimitUntil = rateLimitUntilRaw ? Number(rateLimitUntilRaw) : 0;
  if (Number.isFinite(rateLimitUntil) && rateLimitUntil > Date.now()) {
    const summary: RunSummary = {
      skipped: true,
      reason: "rate_limit_backoff",
      rateLimitUntil,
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
      await env.SNIPER_STATE.put("rate_limit_until", String(until), { expirationTtl: 600 });
      const summary: RunSummary = {
        sensorStatus: "RATE_LIMITED",
        httpStatus: 429,
        rateLimitUntil: until,
        timestamp: nowIso,
      };
      await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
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

  // 4. Decide whether to fire LaunchInstance (instant strike or every 3rd minute fallback)
  let targetShape: string | null = null;
  let triggerReason: string | null = null;
  const minuteBucket = Math.floor(scheduledTimeMs / 60_000);

  if (sensorStatus === "AVAILABLE" && availableShape) {
    targetShape = availableShape;
    triggerReason = "SENSOR-STRIKE";
  } else if (minuteBucket % 3 === 0) {
    const rotIdx = Math.floor(minuteBucket / 3) % FALLBACK_ROTATION.length;
    targetShape = FALLBACK_ROTATION[rotIdx];
    triggerReason = "fallback-3m";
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
    await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  // 5. Duplicate-instance guard before LaunchInstance
  const listUrl = `${baseUrl}/instances?compartmentId=${encodeURIComponent(compartmentId)}`;
  const listRes = await ociRequest(auth, "GET", listUrl, undefined, fetchFn);
  if (listRes.status === 429) {
    const until = Date.now() + 180_000;
    await env.SNIPER_STATE.put("rate_limit_until", String(until), { expirationTtl: 600 });
    const summary: RunSummary = {
      sensorStatus,
      targetShape,
      triggerReason,
      launchStatus: "PRECHECK_RATE_LIMITED",
      httpStatus: 429,
      rateLimitUntil: until,
      timestamp: nowIso,
    };
    await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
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
    await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
    console.log(JSON.stringify({ event: "tick", ...summary }));
    return summary;
  }

  const instances = (await safeJson<Array<{ id?: string; lifecycleState?: string; shapeConfig?: { ocpus?: number; memoryInGBs?: number } }>>(listRes)) ?? [];
  const active = instances.find((i) => i.lifecycleState !== "TERMINATED" && i.lifecycleState !== "TERMINATING");
  if (active && active.id) {
    const sc = active.shapeConfig;
    const lbl = sc?.ocpus && sc?.memoryInGBs ? `existing-${Math.trunc(sc.ocpus)}/${Math.trunc(sc.memoryInGBs)}` : "existing";
    const state: LaunchedState = {
      launched: true,
      source: "existing",
      shape: lbl,
      instanceId: active.id,
      launchedAt: nowIso,
    };
    await env.SNIPER_STATE.put("launched", JSON.stringify(state));
    const summary: RunSummary = {
      launched: true,
      sensorStatus,
      targetShape: lbl,
      triggerReason: "existing_detected",
      launchStatus: "EXISTS",
      httpStatus: 200,
      timestamp: nowIso,
    };
    await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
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
    const state: LaunchedState = {
      launched: true,
      source: "launch",
      shape: targetShape,
      instanceId: inst?.id ?? "unknown",
      launchedAt: nowIso,
    };
    await env.SNIPER_STATE.put("launched", JSON.stringify(state));
    const summary: RunSummary = {
      launched: true,
      sensorStatus,
      targetShape,
      triggerReason,
      launchStatus: "SUCCEEDED",
      httpStatus: launchRes.status,
      timestamp: nowIso,
    };
    await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
    console.log(JSON.stringify({ event: "launched", ...summary }));
    return summary;
  }

  const errPayload = await safeJson<{ code?: string; message?: string }>(launchRes);
  const msg = errPayload?.message ?? "";
  let launchStatus = `HTTP_${launchRes.status}`;
  let newRateLimitUntil: number | null = null;

  if (msg.includes("Out of host capacity") || msg.includes("Out of capacity")) {
    launchStatus = "OUT_OF_CAPACITY";
  } else if (launchRes.status === 429 || errPayload?.code === "TooManyRequests") {
    launchStatus = "RATE_LIMITED";
    newRateLimitUntil = Date.now() + 180_000;
    await env.SNIPER_STATE.put("rate_limit_until", String(newRateLimitUntil), { expirationTtl: 600 });
  } else if (errPayload?.code) {
    launchStatus = `${errPayload.code}:${launchRes.status}`;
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
  await env.SNIPER_STATE.put("last_run", JSON.stringify(summary));
  console.log(JSON.stringify({ event: "tick", ...summary }));
  return summary;
}

export default {
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runScheduledTick(controller.scheduledTime, env));
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "GET" || url.pathname !== "/status") {
      return new Response("Not Found", { status: 404 });
    }

    const expectedToken = (env.STATUS_TOKEN ?? "").trim();
    const authHeader = request.headers.get("authorization") ?? "";
    if (!expectedToken || authHeader !== `Bearer ${expectedToken}`) {
      return new Response("Not Found", { status: 404 });
    }

    const [launched, lastRun, rateLimitUntil] = await Promise.all([
      env.SNIPER_STATE.get<LaunchedState>("launched", "json"),
      env.SNIPER_STATE.get<RunSummary>("last_run", "json"),
      env.SNIPER_STATE.get("rate_limit_until"),
    ]);

    return Response.json({
      launched: Boolean(launched?.launched),
      shape: launched?.shape ?? null,
      source: launched?.source ?? null,
      launchedAt: launched?.launchedAt ?? null,
      rateLimitUntil: rateLimitUntil ? Number(rateLimitUntil) : null,
      lastRun: lastRun ?? null,
    });
  },
} satisfies ExportedHandler<Env>;
