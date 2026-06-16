// POST /api/oauth
// Unified, STATELESS OAuth token proxy for SolarOne.
// Its only job: perform the token exchange/refresh that requires a client_secret,
// so secrets live ONLY here (Vercel env vars) and never inside the iOS app.
// It stores NOTHING ‚Äî request in, provider tokens out, forgotten.
//
// Body: { provider: "tesla" | "enphase", action: "token" | "refresh", ... }
//   token:   tesla   -> { code, code_verifier, redirect_uri }
//            enphase -> { code, redirect_uri }
//   refresh: tesla   -> { refresh_token }
//            enphase -> { refresh_token }

const CFG = {
  tesla: {
    tokenUrl: "https://auth.tesla.com/oauth2/v3/token",
    clientId: () => process.env.TESLA_CLIENT_ID,
    clientSecret: () => process.env.TESLA_CLIENT_SECRET,
    // Tesla: credentials go in the form body
    auth: "body",
  },
  enphase: {
    tokenUrl: "https://api.enphaseenergy.com/oauth/token",
    clientId: () => process.env.ENPHASE_CLIENT_ID,
    clientSecret: () => process.env.ENPHASE_CLIENT_SECRET,
    apiKey: () => process.env.ENPHASE_API_KEY,
    // Enphase: HTTP Basic, params in the query string
    auth: "basic",
  },
};

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "method_not_allowed" });

  const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
  const { provider, action } = body;
  const cfg = CFG[provider];
  if (!cfg) return res.status(400).json({ error: "bad_provider" });
  if (action !== "token" && action !== "refresh") return res.status(400).json({ error: "bad_action" });

  const clientId = cfg.clientId();
  const clientSecret = cfg.clientSecret();
  if (!clientId || !clientSecret) {
    return res.status(500).json({ error: "server_misconfigured", detail: `${provider} credentials not set` });
  }

  // Build the grant parameters
  const params = new URLSearchParams();
  if (action === "token") {
    params.set("grant_type", "authorization_code");
    if (!body.code || !body.redirect_uri) return res.status(400).json({ error: "missing_params" });
    params.set("code", body.code);
    params.set("redirect_uri", body.redirect_uri);
    if (provider === "tesla") {
      if (!body.code_verifier) return res.status(400).json({ error: "missing_code_verifier" });
      params.set("code_verifier", body.code_verifier);
    }
  } else {
    params.set("grant_type", "refresh_token");
    if (!body.refresh_token) return res.status(400).json({ error: "missing_refresh_token" });
    params.set("refresh_token", body.refresh_token);
  }

  // Apply client authentication per provider
  const headers = { "Content-Type": "application/x-www-form-urlencoded" };
  let url = cfg.tokenUrl;
  if (cfg.auth === "basic") {
    const basic = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");
    headers.Authorization = `Basic ${basic}`;
    url = `${cfg.tokenUrl}?${params.toString()}`; // Enphase reads params from the query string
  } else {
    params.set("client_id", clientId);
    params.set("client_secret", clientSecret);
  }

  try {
    const r = await fetch(url, {
      method: "POST",
      headers,
      body: cfg.auth === "basic" ? undefined : params,
    });
    // Providers aren't consistent: Enphase returns plain text on errors, JSON on success.
    const text = await r.text();
    let data;
    try { data = JSON.parse(text); }
    catch { data = { error: "provider_error", detail: text.slice(0, 300) }; }
    if (!r.ok) return res.status(r.status).json(data);
    // Enphase: also hand the app its api_key for direct (device-local) data calls.
    if (provider === "enphase" && cfg.apiKey()) data.api_key = cfg.apiKey();
    return res.status(200).json(data);
  } catch (e) {
    return res.status(502).json({ error: "upstream_error", detail: String(e) });
  }
}
