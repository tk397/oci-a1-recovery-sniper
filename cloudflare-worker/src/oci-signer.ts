export interface OciAuthConfig {
  tenancy: string;
  user: string;
  fingerprint: string;
  privateKeyPem: string;
}

const keyCache = new Map<string, CryptoKey>();

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const normalized = pem.replace(/\\n/g, "\n").replace(/\r\n/g, "\n").trim();
  const blockMatch = normalized.match(
    /-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/
  );
  const base64 = (blockMatch ? blockMatch[1] : normalized).replace(/\s+/g, "");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export async function importPrivateKey(pem: string): Promise<CryptoKey> {
  const cached = keyCache.get(pem);
  if (cached) {
    return cached;
  }
  const keyData = pemToArrayBuffer(pem);
  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyData,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256",
    },
    false,
    ["sign"]
  );
  keyCache.set(pem, cryptoKey);
  return cryptoKey;
}

export async function sha256Base64(text: string): Promise<string> {
  const encoded = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return arrayBufferToBase64(digest);
}

export async function buildOciSignedHeaders(
  auth: OciAuthConfig,
  method: string,
  url: string,
  body?: string,
  dateHeader?: string
): Promise<Record<string, string>> {
  const parsed = new URL(url);
  const upperMethod = method.toUpperCase();
  const lowerMethod = method.toLowerCase();
  const date = dateHeader ?? new Date().toUTCString();
  const host = parsed.host;
  const requestTarget = `${lowerMethod} ${parsed.pathname}${parsed.search}`;

  const headers: Record<string, string> = {
    date,
    host,
    accept: "application/json",
  };

  let signedHeaderNames: string[];
  const signingLines: string[] = [
    `date: ${date}`,
    `(request-target): ${requestTarget}`,
    `host: ${host}`,
  ];

  if (upperMethod === "POST" || upperMethod === "PUT" || upperMethod === "PATCH") {
    const payload = body ?? "";
    const contentLength = String(new TextEncoder().encode(payload).byteLength);
    const contentType = "application/json";
    const bodyHash = await sha256Base64(payload);

    headers["content-length"] = contentLength;
    headers["content-type"] = contentType;
    headers["x-content-sha256"] = bodyHash;

    signingLines.push(
      `content-length: ${contentLength}`,
      `content-type: ${contentType}`,
      `x-content-sha256: ${bodyHash}`
    );
    signedHeaderNames = [
      "date",
      "(request-target)",
      "host",
      "content-length",
      "content-type",
      "x-content-sha256",
    ];
  } else {
    signedHeaderNames = ["date", "(request-target)", "host"];
  }

  const signingString = signingLines.join("\n");
  const key = await importPrivateKey(auth.privateKeyPem);
  const sigBuffer = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingString)
  );
  const signature = arrayBufferToBase64(sigBuffer);
  const keyId = `${auth.tenancy}/${auth.user}/${auth.fingerprint}`;

  headers["authorization"] =
    `Signature version="1",headers="${signedHeaderNames.join(" ")}",` +
    `keyId="${keyId}",algorithm="rsa-sha256",signature="${signature}"`;

  return headers;
}
