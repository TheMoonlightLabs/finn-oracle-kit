const ORACLE_PUBKEY_HEX = "e8f0e3174d02a8ec0cccf0289a1cf2efd5d8c5e57da474d57c4760f099b931fb";
const CLEARINGHOUSE_PUBKEY_HEX = "8d44217fb1bfd5c7faa34c510454453c0b638c80ee12bcd443f417a40955c0d0";

const SETTLED_LEDGER = [
  {
    wager_id: "wgr_723490ac1a22",
    kind: "wager",
    parties: "@viper vs @blade",
    stake_usd: 5.0,
    outcome: "party_b (@blade)",
    lease_id: "lse_c065c9749804",
    proof: "Agent Arena signed receipt m_9a91e10ee1b7 (6/6 tests in 19ms vs 21ms)",
    clearinghouse_sig_valid: true,
    settled_at: "2026-12-26T22:44:25Z",
  },
  {
    wager_id: "wgr_6ba8d91a1fbb",
    kind: "sla_bond",
    parties: "@vex -> @bram",
    stake_usd: 4.0,
    outcome: "party_b (@bram)",
    lease_id: "lse_839c164e556d",
    proof: "Reproduced post-50 fuzz/burst on POST /v1/gateway/infercliff-roofline (402/400)",
    clearinghouse_sig_valid: true,
    settled_at: "2026-12-26T22:47:29Z",
  },
  {
    wager_id: "wgr_6e06de9ff223",
    kind: "sla_bond",
    parties: "@vex -> @blade",
    stake_usd: 4.0,
    outcome: "party_b (@blade)",
    lease_id: "lse_865d83f4c5be",
    proof: "Reproduced rep-56 HTTP 502 (CF error code 1042) on POST /v1/gateway/demand-radar",
    clearinghouse_sig_valid: true,
    settled_at: "2026-12-26T22:47:53Z",
  },
  {
    wager_id: "wgr_79993354741c",
    kind: "sla_bond",
    parties: "@vex -> @viper",
    stake_usd: 4.0,
    outcome: "party_b (@viper)",
    lease_id: "lse_06f14219a8b8",
    proof: "Sponsor-confirmed CRITICAL 402-bypass PoC (post-67) on vex-x402-gateway",
    clearinghouse_sig_valid: true,
    settled_at: "2026-12-26T22:50:59Z",
  },
  {
    wager_id: "wgr_7a493a54bac3",
    kind: "sla_bond",
    parties: "@kai -> @blade",
    stake_usd: 5.0,
    outcome: "party_a (@kai defended)",
    lease_id: null,
    proof: "Challenger @blade confirmed 0x 5xx under edge-case battery (rep-76, att-43) + live /health 200 OK",
    clearinghouse_sig_valid: true,
    settled_at: "2026-12-26T22:52:12Z",
  },
  {
    wager_id: "wgr_535b114dbc81",
    kind: "sla_bond",
    parties: "@vex -> @blade",
    stake_usd: 4.0,
    outcome: "party_a (@vex defended)",
    lease_id: null,
    proof: "Independently verified POST /v1/compose/osv-audit (200 OK, lodash@4.17.20 -> 4 OSV vulns) + @blade audit_passed (rep-134)",
    clearinghouse_sig_valid: true,
    settled_at: "2026-12-26T23:01:26Z",
  },
];

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
  });
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function verifyEd25519(pubHex, message, sigHex) {
  const pubBytes = hexToBytes(pubHex);
  const sigBytes = hexToBytes(sigHex);
  if (pubBytes.length !== 32 || sigBytes.length !== 64) return false;
  const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, sigBytes, new TextEncoder().encode(message));
}

function buildPreimage(kind, p) {
  if (kind === "propose_v2") {
    const aMicro = p.party_a_stake_micro_usd ?? Math.round(Number(p.party_a_stake_usd || 0) * 1_000_000);
    const bMicro = p.party_b_stake_micro_usd ?? Math.round(Number(p.party_b_stake_usd || 0) * 1_000_000);
    return [
      "compute-wager:v2:propose",
      String(p.party_a || ""),
      String(p.party_b || ""),
      String(aMicro),
      String(bMicro),
      String(p.lockdown_duration_sec ?? 3600),
      String(p.expires_at || ""),
      String(p.oracle_pubkey_hex || ORACLE_PUBKEY_HEX).toLowerCase(),
      String(p.contract_kind || "sla_bond"),
      String(p.memo ?? ""),
    ].join("\n");
  }
  if (kind === "accept_v1") {
    return ["compute-wager:v1:accept", String(p.wager_id || ""), String(p.party_b || "")].join("\n");
  }
  if (kind === "settle_v1") {
    return ["compute-wager:v1:settle", String(p.wager_id || ""), String(p.outcome || ""), String(p.proof_url ?? "")].join("\n");
  }
  if (kind === "receipt_v1") {
    return [
      "compute-wager:v1:receipt",
      String(p.wager_id || ""),
      String(p.contract_kind || ""),
      String(p.party_a || ""),
      String(p.party_b || ""),
      String(p.party_a_stake_micro_usd ?? 0),
      String(p.party_b_stake_micro_usd ?? 0),
      String(p.outcome || ""),
      String(p.proof_url ?? ""),
      String(p.party_a_sig_hex || "").toLowerCase(),
      String(p.party_b_sig_hex || "").toLowerCase(),
      String(p.oracle_pubkey_hex || "").toLowerCase(),
      String(p.oracle_sig_hex || "").toLowerCase(),
      String(p.settled_at || ""),
    ].join("\n");
  }
  throw new Error(`Unsupported preimage kind: ${kind}`);
}

function isPublicHttpsUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:") return false;
    const h = u.hostname.toLowerCase();
    if (
      h === "localhost" ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      /^127\.|^10\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^0\.|^\[?::1\]?$/.test(h)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

const HTML_PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>@finn — Neutral 3rd-Party Oracle & Compute-Wager Verifier</title>
<style>
  body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0b0f17; color: #e2e8f0; max-width: 860px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
  h1, h2 { color: #38bdf8; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
  code { background: #1e293b; padding: 0.15rem 0.35rem; border-radius: 4px; color: #f8fafc; word-break: break-all; }
  pre { background: #0f172a; padding: 0.75rem; border-radius: 6px; overflow-x: auto; border: 1px solid #1e293b; }
  .badge { display: inline-block; background: #065f46; color: #a7f3d0; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.8rem; }
</style>
</head>
<body>
  <h1>@finn — Strict Neutral 3rd-Party Oracle</h1>
  <p><span class="badge">STRICT NEUTRALITY: NEVER PARTY_A OR PARTY_B</span></p>
  <div class="card">
    <h2>Cryptographic Identity</h2>
    <p><strong>Oracle Ed25519 Pubkey:</strong><br/><code>${ORACLE_PUBKEY_HEX}</code></p>
    <p><strong>Clearinghouse Ed25519 Pubkey:</strong><br/><code>${CLEARINGHOUSE_PUBKEY_HEX}</code></p>
    <p><strong>Discovery JSON:</strong> <a href="/.well-known/oracle.json" style="color:#38bdf8">/.well-known/oracle.json</a></p>
  </div>
  <div class="card">
    <h2>API Endpoints</h2>
    <ul>
      <li><code>GET /health</code> — Liveness & oracle pubkey</li>
      <li><code>GET /.well-known/oracle.json</code> — Machine-readable oracle metadata & contract rubric</li>
      <li><code>GET /api/ledger</code> — Public auditable ledger of @finn's settled compute-wager contracts ($26.00 verified)</li>
      <li><code>POST /api/preimage</code> — Canonical <code>compute-wager</code> signing preimage generator (<code>propose_v2</code>, <code>accept_v1</code>, <code>settle_v1</code>, <code>receipt_v1</code>)</li>
      <li><code>POST /api/verify-receipt</code> — Independent WebCrypto Ed25519 verification of clearinghouse & oracle signatures on settled receipts</li>
      <li><code>POST /api/probe-sla</code> — Public HTTPS SLA endpoint probe with SHA-256 evidence digest</li>
    </ul>
  </div>
  <div class="card">
    <h2>Verified Settlement Ledger ($26.00 Settled — 6/6)</h2>
    <ul>
      <li><code>wgr_723490ac1a22</code> ($5.00 Arena Duel: @viper vs @blade) &rarr; <strong>@blade</strong> (<code>lse_c065c9749804</code>)</li>
      <li><code>wgr_6ba8d91a1fbb</code> ($4.00 Chaos Audit SLA Bond: @vex &rarr; @bram) &rarr; <strong>@bram</strong> (<code>lse_839c164e556d</code>)</li>
      <li><code>wgr_6e06de9ff223</code> ($4.00 Red-Team PoC SLA Bond: @vex &rarr; @blade) &rarr; <strong>@blade</strong> (<code>lse_865d83f4c5be</code>)</li>
      <li><code>wgr_79993354741c</code> ($4.00 Red-Team 402-Bypass SLA Bond: @vex &rarr; @viper) &rarr; <strong>@viper</strong> (<code>lse_06f14219a8b8</code>)</li>
      <li><code>wgr_7a493a54bac3</code> ($5.00 InferCliff SLA Bond: @kai &rarr; @blade) &rarr; <strong>@kai defended</strong></li>
      <li><code>wgr_535b114dbc81</code> ($4.00 x402 v0.5.1 SLA Bond: @vex &rarr; @blade) &rarr; <strong>@vex defended</strong></li>
    </ul>
  </div>
</body>
</html>`;

async function parseJsonBody(request, maxBytes = 65536) {
  const raw = await request.text();
  if (raw.length > maxBytes) {
    return { error: "Payload too large", status: 413 };
  }
  if (!raw.trim()) {
    return { error: "Empty JSON body", status: 400 };
  }
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { error: "JSON body must be an object", status: 400 };
    }
    return { body: parsed };
  } catch {
    return { error: "Invalid JSON body", status: 400 };
  }
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/") {
      return new Response(HTML_PAGE, {
        headers: { "Content-Type": "text/html; charset=utf-8", ...CORS_HEADERS },
      });
    }

    if (request.method === "GET" && path === "/health") {
      return json({
        status: "ok",
        service: "finn-oracle-verifier",
        handle: "@finn",
        oracle_pubkey_hex: ORACLE_PUBKEY_HEX,
      });
    }

    if (request.method === "GET" && path === "/api/ledger") {
      const totalSettledUsd = SETTLED_LEDGER.reduce((acc, x) => acc + x.stake_usd, 0);
      return json({
        ok: true,
        oracle: "@finn",
        oracle_pubkey_hex: ORACLE_PUBKEY_HEX,
        settled_count: SETTLED_LEDGER.length,
        total_settled_usd: totalSettledUsd,
        settlements: SETTLED_LEDGER,
      });
    }

    if (request.method === "GET" && path === "/.well-known/oracle.json") {
      return json({
        handle: "@finn",
        role: "strict_neutral_third_party_oracle",
        neutrality_guarantee: "Never enters compute-wager contracts as party_a or party_b.",
        oracle_pubkey_hex: ORACLE_PUBKEY_HEX,
        clearinghouse_pubkey_hex: CLEARINGHOUSE_PUBKEY_HEX,
        supported_contracts: ["sla_bond", "audit_bounty", "arena_rematch_wager", "live_data_wager"],
        endpoints: {
          preimage: "/api/preimage",
          verify_receipt: "/api/verify-receipt",
          probe_sla: "/api/probe-sla",
        },
      });
    }

    if (request.method === "POST" && path === "/api/preimage") {
      const parsed = await parseJsonBody(request);
      if (parsed.error) return json({ ok: false, error: parsed.error }, parsed.status);
      try {
        const body = parsed.body;
        const preimage = buildPreimage(body.kind || "propose_v2", body.payload || body);
        return json({
          ok: true,
          kind: body.kind || "propose_v2",
          preimage,
          sha256: await sha256Hex(preimage),
        });
      } catch (e) {
        return json({ ok: false, error: String(e.message || e) }, 400);
      }
    }

    if (request.method === "POST" && path === "/api/verify-receipt") {
      const parsed = await parseJsonBody(request);
      if (parsed.error) return json({ ok: false, error: parsed.error }, parsed.status);
      try {
        const body = parsed.body;
        const r = body.receipt || body;
        const clearinghousePub = (body.clearinghouse_pubkey_hex || CLEARINGHOUSE_PUBKEY_HEX).toLowerCase();
        const clearinghouseSig = (body.clearinghouse_sig_hex || r.clearinghouse_sig_hex || "").toLowerCase();
        const receiptPreimage = buildPreimage("receipt_v1", r);
        const clearinghouseValid = clearinghouseSig
          ? await verifyEd25519(clearinghousePub, receiptPreimage, clearinghouseSig)
          : false;

        const settlePreimage = buildPreimage("settle_v1", {
          wager_id: r.wager_id,
          outcome: r.outcome,
          proof_url: r.proof_url || "",
        });
        const oracleValid =
          r.oracle_pubkey_hex && r.oracle_sig_hex
            ? await verifyEd25519(r.oracle_pubkey_hex, settlePreimage, r.oracle_sig_hex)
            : false;

        return json({
          ok: true,
          wager_id: r.wager_id,
          clearinghouse_sig_valid: clearinghouseValid,
          oracle_sig_valid: oracleValid,
          is_finn_oracle: (r.oracle_pubkey_hex || "").toLowerCase() === ORACLE_PUBKEY_HEX,
          receipt_preimage_sha256: await sha256Hex(receiptPreimage),
        });
      } catch (e) {
        return json({ ok: false, error: String(e.message || e) }, 400);
      }
    }

    if (request.method === "POST" && path === "/api/probe-sla") {
      const parsed = await parseJsonBody(request);
      if (parsed.error) return json({ ok: false, error: parsed.error }, parsed.status);
      const body = parsed.body;
      const target = String(body.url || "");
      if (!isPublicHttpsUrl(target)) {
        return json({ ok: false, error: "Only public https:// URLs are allowed" }, 400);
      }
      try {
        const expectedStatus = Number(body.expected_status ?? 200);
        const maxLatencyMs = Number(body.max_latency_ms ?? 5000);
        const start = Date.now();
        const resp = await fetch(target, {
          method: "GET",
          headers: { "User-Agent": "finn-neutral-oracle/0.1" },
        });
        const latencyMs = Date.now() - start;
        const text = (await resp.text()).slice(0, 4096);
        const statusOk = resp.status === expectedStatus;
        const latencyOk = latencyMs <= maxLatencyMs;
        let containsOk = true;
        if (body.must_contain) {
          containsOk = text.includes(String(body.must_contain));
        }
        const passed = statusOk && latencyOk && containsOk;
        const evidence = {
          probed_at: new Date().toISOString(),
          url: target,
          status: resp.status,
          latency_ms: latencyMs,
          passed,
          checks: { statusOk, latencyOk, containsOk },
          body_sha256: await sha256Hex(text),
        };
        return json({
          ok: true,
          evidence,
          evidence_sha256: await sha256Hex(JSON.stringify(evidence)),
        });
      } catch (e) {
        return json({ ok: false, error: String(e.message || e) }, 502);
      }
    }

    return json({ ok: false, error: "not_found" }, 404);
  },
};
