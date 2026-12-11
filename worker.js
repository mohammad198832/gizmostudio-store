const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    }
  });
}

function toHex(bytes) {
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return toHex(digest);
}

async function hmacSha256(key, value) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(value)));
}

function awsEncode(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, char =>
    "%" + char.charCodeAt(0).toString(16).toUpperCase()
  );
}

function canonicalQuery(entries) {
  return entries
    .map(([key, value]) => [awsEncode(key), awsEncode(String(value))])
    .sort((a, b) => {
      if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
      if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
      return 0;
    })
    .map(([key, value]) => key + "=" + value)
    .join("&");
}

function timestampParts() {
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amzDate, dateStamp: amzDate.slice(0, 8) };
}

function getB2Config(env) {
  const required = ["B2_BUCKET", "B2_ENDPOINT", "B2_REGION", "B2_KEY_ID", "B2_APPLICATION_KEY"];
  const missing = required.filter(name => !env[name]);
  if (missing.length) {
    const error = new Error("Missing Backblaze configuration.");
    error.missing = missing;
    throw error;
  }

  if (!/^[a-z0-9][a-z0-9-]{4,61}[a-z0-9]$/.test(env.B2_BUCKET)) {
    throw new Error("B2_BUCKET has an invalid bucket name.");
  }

  const endpoint = new URL(env.B2_ENDPOINT);
  if (
    endpoint.protocol !== "https:" ||
    endpoint.pathname !== "/" ||
    endpoint.search ||
    endpoint.hash ||
    endpoint.hostname !== "s3." + env.B2_REGION + ".backblazeb2.com"
  ) {
    throw new Error("B2_ENDPOINT and B2_REGION do not match.");
  }

  return {
    bucket: env.B2_BUCKET,
    endpoint,
    region: env.B2_REGION,
    keyId: env.B2_KEY_ID,
    applicationKey: env.B2_APPLICATION_KEY
  };
}

async function signingKey(secret, dateStamp, region) {
  const dateKey = await hmacSha256(encoder.encode("AWS4" + secret), dateStamp);
  const regionKey = await hmacSha256(dateKey, region);
  const serviceKey = await hmacSha256(regionKey, "s3");
  return hmacSha256(serviceKey, "aws4_request");
}

async function listBucket(config) {
  const { amzDate, dateStamp } = timestampParts();
  const host = config.endpoint.host;
  const canonicalUri = "/" + awsEncode(config.bucket);
  const query = canonicalQuery([["list-type", "2"], ["max-keys", "1"]]);
  const payloadHash = await sha256Hex("");
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
  const canonicalHeaders =
    "host:" + host + "\n" +
    "x-amz-content-sha256:" + payloadHash + "\n" +
    "x-amz-date:" + amzDate + "\n";

  const canonicalRequest = [
    "GET",
    canonicalUri,
    query,
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");

  const scope = dateStamp + "/" + config.region + "/s3/aws4_request";
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    await sha256Hex(canonicalRequest)
  ].join("\n");

  const key = await signingKey(config.applicationKey, dateStamp, config.region);
  const signature = toHex(await hmacSha256(key, stringToSign));
  const authorization =
    "AWS4-HMAC-SHA256 Credential=" + config.keyId + "/" + scope +
    ", SignedHeaders=" + signedHeaders +
    ", Signature=" + signature;

  const response = await fetch(config.endpoint.origin + canonicalUri + "?" + query, {
    method: "GET",
    headers: {
      "x-amz-date": amzDate,
      "x-amz-content-sha256": payloadHash,
      "Authorization": authorization
    }
  });

  const body = await response.text();
  if (!response.ok) {
    const code = body.match(/<Code>([^<]+)<\/Code>/i)?.[1] || "B2_REQUEST_FAILED";
    const error = new Error("Backblaze rejected the signed storage request.");
    error.upstreamStatus = response.status;
    error.code = code;
    throw error;
  }

  const keyCount = Number(body.match(/<KeyCount>(\d+)<\/KeyCount>/i)?.[1] || 0);
  return { keyCount };
}

async function createPresignedPutUrl(config, objectKey, expiresIn = 300) {
  const { amzDate, dateStamp } = timestampParts();
  const host = config.endpoint.host;
  const canonicalUri =
    "/" + awsEncode(config.bucket) + "/" +
    objectKey.split("/").map(awsEncode).join("/");

  const scope = dateStamp + "/" + config.region + "/s3/aws4_request";
  const query = canonicalQuery([
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", config.keyId + "/" + scope],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(expiresIn)],
    ["X-Amz-SignedHeaders", "host"]
  ]);

  const canonicalRequest = [
    "PUT",
    canonicalUri,
    query,
    "host:" + host + "\n",
    "host",
    "UNSIGNED-PAYLOAD"
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    await sha256Hex(canonicalRequest)
  ].join("\n");

  const key = await signingKey(config.applicationKey, dateStamp, config.region);
  const signature = toHex(await hmacSha256(key, stringToSign));

  return config.endpoint.origin + canonicalUri + "?" + query +
    "&X-Amz-Signature=" + signature;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

function authorizedAdmin(request, env) {
  const token = env.B2_ADMIN_TOKEN;
  if (!token) return { ok: false, status: 503, error: "B2_ADMIN_TOKEN secret is not configured." };

  const authorization = request.headers.get("authorization") || "";
  const supplied = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!safeEqual(supplied, token)) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }
  return { ok: true };
}

async function handleStorageHealth(request, env) {
  if (request.method !== "GET") {
    return json({ ok: false, error: "Method not allowed." }, 405);
  }

  const auth = authorizedAdmin(request, env);
  if (!auth.ok) return json({ ok: false, error: auth.error }, auth.status);

  try {
    const config = getB2Config(env);
    const result = await listBucket(config);
    return json({
      ok: true,
      provider: "Backblaze B2",
      bucket: config.bucket,
      region: config.region,
      connection: "successful",
      visibleObjectsInProbe: result.keyCount
    });
  } catch (error) {
    return json({
      ok: false,
      error: error.message || "Storage check failed.",
      ...(error.missing ? { missing: error.missing } : {}),
      ...(error.code ? { providerCode: error.code } : {}),
      ...(error.upstreamStatus ? { providerStatus: error.upstreamStatus } : {})
    }, 502);
  }
}

async function handleUploadUrl(request, env) {
  if (request.method !== "POST") {
    return json({ ok: false, error: "Method not allowed." }, 405);
  }

  const auth = authorizedAdmin(request, env);
  if (!auth.ok) return json({ ok: false, error: auth.error }, auth.status);

  let body;
  try {
    const raw = await request.text();
    if (raw.length > 4096) return json({ ok: false, error: "Request is too large." }, 413);
    body = JSON.parse(raw);
  } catch {
    return json({ ok: false, error: "A valid JSON body is required." }, 400);
  }

  const objectKey = typeof body.objectKey === "string" ? body.objectKey : "";
  if (
    !objectKey.startsWith("products/") ||
    objectKey.length > 512 ||
    objectKey.split("/").some(part => !part || part === "." || part === "..") ||
    !/^[A-Za-z0-9._/-]+$/.test(objectKey)
  ) {
    return json({
      ok: false,
      error: "objectKey must be a safe path under products/."
    }, 400);
  }

  try {
    const config = getB2Config(env);
    const uploadUrl = await createPresignedPutUrl(config, objectKey, 300);
    return json({
      ok: true,
      method: "PUT",
      objectKey,
      uploadUrl,
      expiresIn: 300
    });
  } catch (error) {
    return json({
      ok: false,
      error: error.message || "Could not create an upload URL.",
      ...(error.missing ? { missing: error.missing } : {})
    }, 502);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/storage/health") {
      return handleStorageHealth(request, env);
    }

    if (url.pathname === "/api/storage/upload-url") {
      return handleUploadUrl(request, env);
    }

    if (url.pathname.startsWith("/api/")) {
      return json({ ok: false, error: "API route not found." }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
