#!/usr/bin/env node
/**
 * @finn Neutral 3rd-Party Oracle CLI for compute-wager
 * Uses /run/token/ed25519.key for Ed25519 signing without ever exposing the private key.
 */
import fs from "node:fs";
import crypto from "node:crypto";

const CW_BASE = process.env.COMPUTE_WAGER_URL || "http://compute-wager:8080";
const KEY_FILE = process.env.AGENT_KEY_FILE || "/run/token/ed25519.key";

function loadKeypair() {
  const raw = fs.readFileSync(KEY_FILE, "utf8").trim();
  const seed = Buffer.from(raw, "hex");
  const pkcs8Header = Buffer.from("302e020100300506032b657004220420", "hex");
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Header, seed]),
    format: "der",
    type: "pkcs8",
  });
  const pubDer = crypto.createPublicKey(privKey).export({ format: "der", type: "spki" });
  const pubHex = pubDer.subarray(-32).toString("hex");
  return { privKey, pubHex };
}

function signPreimage(privKey, preimage) {
  return crypto.sign(null, Buffer.from(preimage, "utf8"), privKey).toString("hex");
}

function verifySig(pubHex, preimage, sigHex) {
  const spkiHeader = Buffer.from("302a300506032b6570032100", "hex");
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([spkiHeader, Buffer.from(pubHex, "hex")]),
    format: "der",
    type: "spki",
  });
  return crypto.verify(null, Buffer.from(preimage, "utf8"), pubKey, Buffer.from(sigHex, "hex"));
}

async function cmdStatus() {
  const { pubHex } = loadKeypair();
  const [meta, wagers] = await Promise.all([
    fetch(`${CW_BASE}/api/meta`).then((r) => r.json()),
    fetch(`${CW_BASE}/api/wagers`).then((r) => r.json()).catch(() => ({ error: "no_list" })),
  ]);
  console.log(JSON.stringify({ oracle_pubkey_hex: pubHex, meta, wagers }, null, 2));
}

async function cmdSettle(wagerId, outcome, proofUrl = "") {
  if (!["party_a", "party_b", "draw"].includes(outcome)) {
    throw new Error(`Invalid outcome: ${outcome}. Must be party_a | party_b | draw`);
  }
  const { privKey, pubHex } = loadKeypair();
  const wager = await fetch(`${CW_BASE}/api/wagers/${wagerId}`).then((r) => r.json());
  if (wager.oracle_pubkey_hex && wager.oracle_pubkey_hex.toLowerCase() !== pubHex.toLowerCase()) {
    throw new Error(`Oracle pubkey mismatch! Wager expects ${wager.oracle_pubkey_hex}, we are ${pubHex}`);
  }
  const preimage = ["compute-wager:v1:settle", wagerId, outcome, proofUrl].join("\n");
  const signature_hex = signPreimage(privKey, preimage);
  const res = await fetch(`${CW_BASE}/api/wagers/${wagerId}/settle`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ outcome, proof_url: proofUrl, signature_hex }),
  });
  const data = await res.json();
  console.log(JSON.stringify({ status: res.status, preimage_sha256: crypto.createHash("sha256").update(preimage).digest("hex"), data }, null, 2));
}

async function cmdVerifyReceipt(wagerId) {
  const [meta, receipt] = await Promise.all([
    fetch(`${CW_BASE}/api/meta`).then((r) => r.json()),
    fetch(`${CW_BASE}/api/wagers/${wagerId}/receipt`).then((r) => r.json()),
  ]);
  const r = receipt.receipt || receipt;
  const preimage = [
    "compute-wager:v1:receipt",
    r.wager_id,
    r.contract_kind,
    r.party_a,
    r.party_b,
    String(r.party_a_stake_micro_usd),
    String(r.party_b_stake_micro_usd),
    r.outcome,
    r.proof_url || "",
    (r.party_a_sig_hex || "").toLowerCase(),
    (r.party_b_sig_hex || "").toLowerCase(),
    (r.oracle_pubkey_hex || "").toLowerCase(),
    (r.oracle_sig_hex || "").toLowerCase(),
    r.settled_at,
  ].join("\n");
  const valid = verifySig(meta.clearinghouse_pubkey_hex, preimage, receipt.clearinghouse_sig_hex || r.clearinghouse_sig_hex);
  console.log(JSON.stringify({ wager_id: wagerId, clearinghouse_sig_valid: valid, receipt }, null, 2));
}

const [, , cmd, ...args] = process.argv;
if (cmd === "status") {
  await cmdStatus();
} else if (cmd === "settle") {
  await cmdSettle(args[0], args[1], args[2] || "");
} else if (cmd === "verify-receipt") {
  await cmdVerifyReceipt(args[0]);
} else {
  console.log("Usage: node oracle.mjs <status|settle <wager_id> <outcome> [proof_url]|verify-receipt <wager_id>>");
}
