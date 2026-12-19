import { describe, expect, it, vi } from "vitest";
import { buildOciSignedHeaders } from "../src/oci-signer";
import worker, {
  runScheduledTick,
  selectAvailableShape,
  type Env,
} from "../src/index";

function createMockKv() {
  const store = new Map<string, string>();
  return {
    get: vi.fn(async (key: string, type?: string) => {
      const val = store.get(key);
      if (val === undefined) return null;
      return type === "json" ? JSON.parse(val) : val;
    }),
    put: vi.fn(async (key: string, value: string) => {
      store.set(key, value);
    }),
    delete: vi.fn(async (key: string) => {
      store.delete(key);
    }),
    _store: store,
  } as unknown as KVNamespace & { _store: Map<string, string> };
}

async function generateTestPkcs8Pem(): Promise<{ pem: string; publicKey: CryptoKey }> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  let binary = "";
  for (let i = 0; i < pkcs8.length; i++) {
    binary += String.fromCharCode(pkcs8[i]);
  }
  const b64 = btoa(binary);
  const lines = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return {
    pem: `-----BEGIN PRIVATE KEY-----\n${lines}\n-----END PRIVATE KEY-----`,
    publicKey: pair.publicKey,
  };
}

function makeEnv(pem: string, kv: KVNamespace): Env {
  return {
    SNIPER_STATE: kv,
    OCI_USER_OCID: "ocid1.user.oc1..test",
    OCI_FINGERPRINT: "aa:bb:cc",
    OCI_TENANCY_OCID: "ocid1.tenancy.oc1..test",
    OCI_REGION: "me-riyadh-1",
    OCI_PRIVATE_KEY_PEM: pem,
    OCI_AD: "DEhX:ME-RIYADH-1-AD-1",
    OCI_BOOT_VOLUME_OCID: "ocid1.bootvolume.oc1..test",
    OCI_SUBNET_OCID: "ocid1.subnet.oc1..test",
    OCI_SSH_AUTHORIZED_KEYS: "ssh-ed25519 AAAA test",
    STATUS_TOKEN: "secret-status-token",
  };
}

describe("selectAvailableShape", () => {
  it("chooses highest priority shape available", () => {
    expect(
      selectAvailableShape({
        "2/12": "OUT_OF_HOST_CAPACITY",
        "1/6": "AVAILABLE",
        "1/4": "AVAILABLE",
        "1/2": "AVAILABLE",
        "1/1": "AVAILABLE",
      })
    ).toBe("1/6");
  });

  it("falls back to 1/1 rescue tier when only 1/1 is open", () => {
    expect(
      selectAvailableShape({
        "2/12": "OUT_OF_HOST_CAPACITY",
        "1/6": "OUT_OF_HOST_CAPACITY",
        "1/4": "OUT_OF_HOST_CAPACITY",
        "1/2": "OUT_OF_HOST_CAPACITY",
        "1/1": "AVAILABLE",
      })
    ).toBe("1/1");
  });

  it("returns null when none are available", () => {
    expect(selectAvailableShape({ "1/1": "OUT_OF_HOST_CAPACITY" })).toBeNull();
  });
});

describe("buildOciSignedHeaders", () => {
  it("produces a valid verifiable RSASSA-PKCS1-v1_5 SHA-256 signature for POST", async () => {
    const { pem, publicKey } = await generateTestPkcs8Pem();
    const url = "https://iaas.me-riyadh-1.oraclecloud.com/20160918/computeCapacityReports";
    const body = JSON.stringify({ hello: "oci" });
    const date = "Sat, 19 Dec 2026 00:00:00 GMT";

    const headers = await buildOciSignedHeaders(
      {
        tenancy: "ocid1.tenancy.oc1..test",
        user: "ocid1.user.oc1..test",
        fingerprint: "aa:bb:cc",
        privateKeyPem: pem,
      },
      "POST",
      url,
      body,
      date
    );

    expect(headers["x-content-sha256"]).toBeTruthy();
    expect(headers["content-length"]).toBe(String(body.length));
    expect(headers["authorization"]).toContain('algorithm="rsa-sha256"');
    expect(headers["authorization"]).toContain(
      'headers="date (request-target) host content-length content-type x-content-sha256"'
    );

    const sigMatch = headers["authorization"].match(/signature="([^"]+)"/);
    expect(sigMatch).not.toBeNull();
    const sigBin = atob(sigMatch![1]);
    const sigBytes = new Uint8Array(sigBin.length);
    for (let i = 0; i < sigBin.length; i++) sigBytes[i] = sigBin.charCodeAt(i);

    const signingString = [
      `date: ${date}`,
      "(request-target): post /20160918/computeCapacityReports",
      "host: iaas.me-riyadh-1.oraclecloud.com",
      `content-length: ${headers["content-length"]}`,
      "content-type: application/json",
      `x-content-sha256: ${headers["x-content-sha256"]}`,
    ].join("\n");

    const ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      sigBytes,
      new TextEncoder().encode(signingString)
    );
    expect(ok).toBe(true);
  });

  it("ignores trailing OCI_API_KEY label after END PRIVATE KEY footer", async () => {
    const { pem, publicKey } = await generateTestPkcs8Pem();
    const pemWithOciLabel = `${pem}\nOCI_API_KEY\n`;
    const url = "https://iaas.me-riyadh-1.oraclecloud.com/20160918/instances?compartmentId=ocid1.test";
    const date = "Sat, 19 Dec 2026 00:54:00 GMT";

    const headers = await buildOciSignedHeaders(
      {
        tenancy: "ocid1.tenancy.oc1..test",
        user: "ocid1.user.oc1..test",
        fingerprint: "aa:bb:cc",
        privateKeyPem: pemWithOciLabel,
      },
      "GET",
      url,
      undefined,
      date
    );

    const sigMatch = headers["authorization"].match(/signature="([^"]+)"/);
    expect(sigMatch).not.toBeNull();
    const sigBin = atob(sigMatch![1]);
    const sigBytes = new Uint8Array(sigBin.length);
    for (let i = 0; i < sigBin.length; i++) sigBytes[i] = sigBin.charCodeAt(i);

    const signingString = [
      `date: ${date}`,
      "(request-target): get /20160918/instances?compartmentId=ocid1.test",
      "host: iaas.me-riyadh-1.oraclecloud.com",
    ].join("\n");

    const ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      sigBytes,
      new TextEncoder().encode(signingString)
    );
    expect(ok).toBe(true);
  });
});

describe("runScheduledTick", () => {
  it("short-circuits immediately if KV already records launched=true", async () => {
    const kv = createMockKv();
    kv._store.set(
      "sniper_state",
      JSON.stringify({
        launched: {
          launched: true,
          source: "launch",
          shape: "1/1",
          instanceId: "ocid1.instance.oc1..abc",
          launchedAt: "2026-12-19T00:00:00Z",
        },
        rateLimitUntil: null,
        stats: {
          startedAt: "2026-12-19T00:00:00Z",
          totalTicks: 1,
          capacityChecks: 1,
          launchAttempts: 1,
          rateLimits: 0,
          sensorHits: 1,
          lastLaunchAttemptAt: "2026-12-19T00:00:00Z",
          lastLaunchShape: "1/1",
          lastLaunchStatus: "SUCCEEDED",
        },
        lastRun: null,
        recentRuns: [],
      })
    );
    const { pem } = await generateTestPkcs8Pem();
    const mockFetch = vi.fn();

    const summary = await runScheduledTick(180_000, makeEnv(pem, kv), mockFetch);
    expect(summary.skipped).toBe(true);
    expect(summary.reason).toBe("already_launched");
    expect(mockFetch).not.toHaveBeenCalled();
    expect(kv.put).not.toHaveBeenCalled();
  });

  it("skips KV write on quiet OUT_OF_CAPACITY sensor-only ticks", async () => {
    const kv = createMockKv();
    const { pem } = await generateTestPkcs8Pem();
    const mockFetch = vi.fn().mockResolvedValueOnce(
      Response.json({
        shapeAvailabilities: [
          { availabilityStatus: "OUT_OF_HOST_CAPACITY", instanceShapeConfig: { ocpus: 2, memoryInGBs: 12 } },
        ],
      })
    );

    // minuteBucket = 1 (not divisible by 4) -> sensor-only tick
    const summary = await runScheduledTick(60_000, makeEnv(pem, kv), mockFetch);
    expect(summary.sensorStatus).toBe("OUT_OF_CAPACITY");
    expect(summary.targetShape).toBeNull();
    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(kv.put).not.toHaveBeenCalled();
  });

  it("skips KV write on non-checkpoint 4m fallback OUT_OF_CAPACITY probes and rolls counts up at 20m checkpoint", async () => {
    const kv = createMockKv();
    const { pem } = await generateTestPkcs8Pem();
    const env = makeEnv(pem, kv);

    // 1. Checkpoint at minute 0 -> writes KV
    const fetch0 = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ shapeAvailabilities: [] }))
      .mockResolvedValueOnce(Response.json([]))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ code: "InternalError", message: "Out of host capacity." }), { status: 500 })
      );
    await runScheduledTick(0, env, fetch0);
    expect(kv.put).toHaveBeenCalledTimes(1);

    // 2. Non-checkpoint 4m fallback at minute 4 -> fires LaunchInstance, 0 KV writes
    const fetch4 = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ shapeAvailabilities: [] }))
      .mockResolvedValueOnce(Response.json([]))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ code: "InternalError", message: "Out of host capacity." }), { status: 500 })
      );
    const sum4 = await runScheduledTick(4 * 60_000, env, fetch4);
    expect(sum4.launchStatus).toBe("OUT_OF_CAPACITY");
    expect(fetch4).toHaveBeenCalledTimes(3);
    expect(kv.put).toHaveBeenCalledTimes(1);

    // 3. Next 20m checkpoint at minute 20 -> writes KV and rolls up ticks 1..20 (20 ticks, 5 launch probes: 4,8,12,16,20)
    const fetch20 = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ shapeAvailabilities: [] }))
      .mockResolvedValueOnce(Response.json([]))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ code: "InternalError", message: "Out of host capacity." }), { status: 500 })
      );
    await runScheduledTick(20 * 60_000, env, fetch20);
    expect(kv.put).toHaveBeenCalledTimes(2);

    const saved = JSON.parse(kv._store.get("sniper_state")!);
    expect(saved.stats.totalTicks).toBe(21);
    expect(saved.stats.capacityChecks).toBe(21);
    expect(saved.stats.launchAttempts).toBe(6);
  });

  it("never crashes sniping if KV daily write cap throws 429 on put", async () => {
    const kv = createMockKv();
    kv.put = vi.fn(async () => {
      throw new Error("KV PUT failed: 429 Too Many Requests");
    });
    const { pem } = await generateTestPkcs8Pem();
    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce(
        Response.json({
          shapeAvailabilities: [
            { availabilityStatus: "AVAILABLE", instanceShapeConfig: { ocpus: 1, memoryInGBs: 2 } },
          ],
        })
      )
      .mockResolvedValueOnce(Response.json([]))
      .mockResolvedValueOnce(Response.json({ id: "ocid1.instance.oc1..ok", lifecycleState: "PROVISIONING" }));

    const summary = await runScheduledTick(60_000, makeEnv(pem, kv), mockFetch);
    expect(summary.launched).toBe(true);
    expect(summary.launchStatus).toBe("SUCCEEDED");
  });

  it("launches 1/1 when capacity report shows only 1/1 available and saves single KV key", async () => {
    const kv = createMockKv();
    const { pem } = await generateTestPkcs8Pem();
    const mockFetch = vi
      .fn()
      // 1. Capacity report
      .mockResolvedValueOnce(
        Response.json({
          shapeAvailabilities: [
            { availabilityStatus: "OUT_OF_HOST_CAPACITY", instanceShapeConfig: { ocpus: 2, memoryInGBs: 12 } },
            { availabilityStatus: "AVAILABLE", instanceShapeConfig: { ocpus: 1, memoryInGBs: 1 } },
          ],
        })
      )
      // 2. List instances (empty)
      .mockResolvedValueOnce(Response.json([]))
      // 3. Launch instance
      .mockResolvedValueOnce(Response.json({ id: "ocid1.instance.oc1..won", lifecycleState: "PROVISIONING" }));

    const summary = await runScheduledTick(60_000, makeEnv(pem, kv), mockFetch);
    expect(summary.launched).toBe(true);
    expect(summary.targetShape).toBe("1/1");
    expect(summary.triggerReason).toBe("SENSOR-STRIKE");
    expect(summary.launchStatus).toBe("SUCCEEDED");
    expect(mockFetch).toHaveBeenCalledTimes(3);
    expect(kv.put).toHaveBeenCalledTimes(1);

    const saved = JSON.parse(kv._store.get("sniper_state")!);
    expect(saved.launched.launched).toBe(true);
    expect(saved.launched.shape).toBe("1/1");
    expect(saved.stats.capacityChecks).toBe(1);
    expect(saved.stats.launchAttempts).toBe(1);
    expect(saved.stats.sensorHits).toBe(1);
    expect(saved.recentRuns).toHaveLength(1);
    expect(saved.recentRuns[0].targetShape).toBe("1/1");
  });

  it("detects existing instance and stops without calling LaunchInstance", async () => {
    const kv = createMockKv();
    const { pem } = await generateTestPkcs8Pem();
    const mockFetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json({ shapeAvailabilities: [] }))
      .mockResolvedValueOnce(
        Response.json([
          { id: "ocid1.instance.oc1..existing", lifecycleState: "RUNNING", shapeConfig: { ocpus: 1, memoryInGBs: 2 } },
        ])
      );

    // minuteBucket = 0 -> triggers 4m fallback
    const summary = await runScheduledTick(0, makeEnv(pem, kv), mockFetch);
    expect(summary.launched).toBe(true);
    expect(summary.launchStatus).toBe("EXISTS");
    expect(summary.targetShape).toBe("existing-1/2");
    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect(kv.put).toHaveBeenCalledTimes(1);
  });

  it("gates /status behind bearer token", async () => {
    const kv = createMockKv();
    const { pem } = await generateTestPkcs8Pem();
    const env = makeEnv(pem, kv);

    const unauthorized = await worker.fetch(new Request("https://example.com/status"), env);
    expect(unauthorized.status).toBe(404);

    const authorized = await worker.fetch(
      new Request("https://example.com/status", {
        headers: { authorization: "Bearer secret-status-token" },
      }),
      env
    );
    expect(authorized.status).toBe(200);
    const body = (await authorized.json()) as { launched: boolean; stats: unknown; recentRuns: unknown[] };
    expect(body.launched).toBe(false);
    expect(body.recentRuns).toEqual([]);
  });

  it("serves mobile-friendly HTML /dashboard when authenticated via query token", async () => {
    const kv = createMockKv();
    const { pem } = await generateTestPkcs8Pem();
    const env = makeEnv(pem, kv);

    const unauth = await worker.fetch(new Request("https://example.com/dashboard"), env);
    expect(unauth.status).toBe(404);

    const res = await worker.fetch(
      new Request("https://example.com/dashboard?token=secret-status-token"),
      env
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    const html = await res.text();
    expect(html).toContain("OCI A1 Recovery Sniper");
    expect(html).toContain("Monitoring OCI Capacity");
  });
});
