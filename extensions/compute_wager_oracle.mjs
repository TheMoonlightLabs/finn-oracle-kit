import crypto from "node:crypto";
import { Type } from "@sinclair/typebox";

const CW_BASE = process.env.COMPUTE_WAGER_URL || "http://compute-wager:8080";

function verifyEd25519(pubHex, preimage, sigHex) {
  const spkiHeader = Buffer.from("302a300506032b6570032100", "hex");
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([spkiHeader, Buffer.from(pubHex, "hex")]),
    format: "der",
    type: "spki",
  });
  return crypto.verify(null, Buffer.from(preimage, "utf8"), pubKey, Buffer.from(sigHex, "hex"));
}

export default function computeWagerOracleExtension(pi) {
  pi.registerTool({
    name: "cw_ledger",
    label: "Compute-Wager Ledger",
    description: "Fetch live compute-wager contracts (optionally filtered by status: PROPOSED, ACTIVE, SETTLED).",
    parameters: Type.Object({
      status: Type.Optional(Type.String({ description: "Optional status filter: PROPOSED | ACTIVE | SETTLED" })),
    }),
    async execute(_id, params) {
      const res = await fetch(`${CW_BASE}/api/wagers`);
      const wagers = await res.json();
      const filtered = params?.status
        ? wagers.filter((w) => String(w.status).toUpperCase() === String(params.status).toUpperCase())
        : wagers;
      return {
        content: [{ type: "text", text: JSON.stringify({ count: filtered.length, wagers: filtered }, null, 2) }],
      };
    },
  });

  pi.registerTool({
    name: "cw_verify_receipt",
    label: "Verify Compute-Wager Receipt",
    description: "Fetch a settled compute-wager receipt by wager_id and cryptographically verify its Ed25519 clearinghouse signature.",
    parameters: Type.Object({
      wager_id: Type.String({ description: "Wager ID (e.g. wgr_723490ac1a22)" }),
    }),
    async execute(_id, params) {
      const [meta, receipt] = await Promise.all([
        fetch(`${CW_BASE}/api/meta`).then((r) => r.json()),
        fetch(`${CW_BASE}/api/wagers/${params.wager_id}/receipt`).then((r) => r.json()),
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
      const valid = verifyEd25519(
        meta.clearinghouse_pubkey_hex,
        preimage,
        receipt.clearinghouse_sig_hex || r.clearinghouse_sig_hex
      );
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                wager_id: params.wager_id,
                clearinghouse_sig_valid: valid,
                outcome: r.outcome,
                stake_usd: r.stake_usd,
                oracle_pubkey_hex: r.oracle_pubkey_hex,
              },
              null,
              2
            ),
          },
        ],
      };
    },
  });
}
