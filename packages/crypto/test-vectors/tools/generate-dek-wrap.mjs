import { writeFileSync } from "node:fs";

import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";

function lpEncode(fields) {
  const parts = [];
  for (const f of fields) {
    const bytes =
      f instanceof Uint8Array ? f : new TextEncoder().encode(typeof f === "number" ? String(f) : f);
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, bytes.length, false);
    parts.push(len, bytes);
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, "0")).join("");
const pat = (prefix, n) => Uint8Array.from({ length: n }, (_, i) => (prefix + i) % 256);

const suite = new CipherSuite({
  kem: new XWing(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

async function keyPairFromSeed(seed) {
  const kp = await suite.kem.generateKeyPairDerand(seed.slice());
  const sk = new Uint8Array(await suite.kem.serializePrivateKey(kp.privateKey));
  if (hex(sk) !== hex(seed)) throw new Error("X-Wing private key must serialize as its seed");
  return { sk, pk: new Uint8Array(await suite.kem.serializePublicKey(kp.publicKey)) };
}

const { sk: skRm, pk: pkRm } = await keyPairFromSeed(pat(0x70, 32));
const { sk: skSm, pk: pkSm } = await keyPairFromSeed(pat(0xb0, 32));
const serverFpHex = hex(
  new Uint8Array(await crypto.subtle.digest("SHA-256", pkSm.slice())).slice(0, 16),
);

const projectId = "proj-0001";
const environmentId = "env-prod-0001";
const epoch = 3;
const recipientUserId = "user-recipient-0002";
const infoFields = ["maruhi/v2/dek-wrap", projectId, environmentId, epoch, recipientUserId];
const info = lpEncode(infoFields);
const serverInfoFields = ["maruhi/v2/dek-wrap", projectId, environmentId, epoch, serverFpHex];
const serverInfo = lpEncode(serverInfoFields);
const dek = pat(0x80, 32);
const ekm = pat(0x90, 64);
const ekm2 = pat(0xc0, 64);
const aad = new Uint8Array(0);

async function seal(infoBytes, recipientPk, sealEkm) {
  const sender = await suite.createSenderContext({
    recipientPublicKey: await suite.kem.deserializePublicKey(recipientPk.slice().buffer),
    info: infoBytes.slice().buffer,
    ekm: sealEkm.slice().buffer,
  });
  const ct = new Uint8Array(await sender.seal(dek.slice().buffer, aad.slice().buffer));
  return { enc: new Uint8Array(sender.enc), ct };
}

const { enc, ct } = await seal(info, pkRm, ekm);
const { enc: serverEnc, ct: serverCt } = await seal(serverInfo, pkSm, ekm2);

const tamperedEnc = enc.slice();
tamperedEnc[0] ^= 0x01;

const wrongServerFp = `${(Number.parseInt(serverFpHex.slice(0, 2), 16) ^ 0x01)
  .toString(16)
  .padStart(2, "0")}${serverFpHex.slice(2)}`;

const vector = {
  description:
    "CRYPTO_SPEC §5: DEK wrap (HPKE Base mode single Seal, MLKEM768-X25519 (X-Wing, 0x647a)+HKDF-SHA256+AES-256-GCM — the maruhi/v2 suite). info is the §2.1 encoding. Seal is pinned by hpke-js (@hpke/hybridkem-x-wing) with a fixed 64-byte ekm (the encapsulation randomness: ML-KEM's 32 bytes, then X25519's 32 bytes); the panva implementation is verified in the Open direction + roundtrip",
  info_fields_order: ["domain", "project_id", "environment_id", "epoch", "recipient_user_id"],
  server_recipient_note:
    "Recipient class server (§9. 2026-08-12): the recipient_user_id position of info carries the server key FP (lowercase hex of SHA-256(server_enc_pub)[:16]). Pinned by server-basic and its negatives",
  recipient_keypair: {
    skRm_hex: hex(skRm),
    pkRm_hex: hex(pkRm),
    note: "skRm is the 32-byte X-Wing seed, the private key's serialized form (draft-connolly-cfrg-xwing-kem-11 §5.2); pkRm (1216 bytes) is computed from it. The seed-to-key step is verified by the X-Wing known-answer vectors (hpke/)",
  },
  server_keypair: {
    skSm_hex: hex(skSm),
    pkSm_hex: hex(pkSm),
    server_key_fingerprint_hex: serverFpHex,
    note: "The server (deployment) key. skSm is its 32-byte X-Wing seed, imported directly with no HPKE DeriveKeyPair (§9). FP = SHA-256(pkSm)[:16] (§9 — enc key only, so the §3 definition does not apply)",
  },
  vectors: [
    {
      name: "basic",
      domain: "maruhi/v2/dek-wrap",
      project_id: projectId,
      environment_id: environmentId,
      epoch,
      recipient_user_id: recipientUserId,
      info_hex: hex(info),
      dek_hex: hex(dek),
      ekm_hex: hex(ekm),
      aad_hex: "",
      enc_hex: hex(enc),
      ciphertext_hex: hex(ct),
    },
    {
      name: "server-basic",
      domain: "maruhi/v2/dek-wrap",
      project_id: projectId,
      environment_id: environmentId,
      epoch,
      recipient_class: "server",
      server_key_fingerprint_hex: serverFpHex,
      info_hex: hex(serverInfo),
      dek_hex: hex(dek),
      ekm_hex: hex(ekm2),
      aad_hex: "",
      enc_hex: hex(serverEnc),
      ciphertext_hex: hex(serverCt),
      note: "A positive case wrapping the same epoch DEK as basic to the server key (recipient class server). The recipient position of info is the server key FP",
    },
  ],
  negative: [
    {
      name: "info-epoch-mismatch",
      base: "basic",
      open_info_hex: hex(
        lpEncode(["maruhi/v2/dek-wrap", projectId, environmentId, 4, recipientUserId]),
      ),
      must_fail: true,
      note: "Substituting the epoch (transplanting to another epoch) fails Open",
    },
    {
      name: "info-recipient-mismatch",
      base: "basic",
      open_info_hex: hex(
        lpEncode(["maruhi/v2/dek-wrap", projectId, environmentId, epoch, "user-owner-0001"]),
      ),
      must_fail: true,
      note: "Substituting the recipient (transplanting a wrap addressed to another member) fails Open",
    },
    {
      name: "info-environment-mismatch",
      base: "basic",
      open_info_hex: hex(
        lpEncode(["maruhi/v2/dek-wrap", projectId, "env-dev-0002", epoch, recipientUserId]),
      ),
      must_fail: true,
      note: "Substituting the environment fails Open (context binding of the environment model)",
    },
    {
      name: "enc-tampered",
      base: "basic",
      enc_hex: hex(tamperedEnc),
      must_fail: true,
      note: "Tampering with enc (the X-Wing encapsulated key, 1120 bytes) fails Open (ML-KEM decapsulation rejects implicitly, so the AEAD open fails)",
    },
    {
      name: "server-info-member-user-id",
      base: "server-basic",
      open_info_hex: hex(
        lpEncode(["maruhi/v2/dek-wrap", projectId, environmentId, epoch, recipientUserId]),
      ),
      must_fail: true,
      note: "info with a member user_id in the recipient position of a server-bound wrap fails Open (rejects transplant across recipient classes)",
    },
    {
      name: "server-info-fp-mismatch",
      base: "server-basic",
      open_info_hex: hex(
        lpEncode(["maruhi/v2/dek-wrap", projectId, environmentId, epoch, wrongServerFp]),
      ),
      must_fail: true,
      note: "info with another server key's FP in the recipient position fails Open (rejects transplant between server keys)",
    },
    {
      name: "member-info-server-fp",
      base: "basic",
      open_info_hex: hex(
        lpEncode(["maruhi/v2/dek-wrap", projectId, environmentId, epoch, serverFpHex]),
      ),
      must_fail: true,
      note: "info with a server key FP in the recipient position of a member-bound wrap also fails Open (rejects reverse-direction recipient-class transplant)",
    },
  ],
};

writeFileSync(new URL("../dek-wrap.json", import.meta.url), `${JSON.stringify(vector, null, 2)}\n`);
console.log("wrote dek-wrap.json");
