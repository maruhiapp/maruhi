import * as HPKE from "hpke";

import {
  exportEncryptionPublicKey,
  importEncryptionPrivateSeed,
  importEncryptionPublicKey,
} from "../../src/index.ts";
import hpkePqVectors from "../../test-vectors/hpke/hpke-pq-draft05-base-mlkem768x25519-hkdfsha256-chacha20poly1305.json" with { type: "json" };
import xwingVectors from "../../test-vectors/hpke/xwing-draft-connolly-cfrg-xwing-kem-11.json" with { type: "json" };
import { type CheckResult, Checks, fromHex, toHex } from "./support.ts";

// CRYPTO_SPEC §11 (1) and (2): the X-Wing known answers of draft-connolly-cfrg-xwing-kem-11 and
// the KEM part of draft-ietf-hpke-pq-05's MLKEM768-X25519 vector, through the same `hpke` KEM
// the product uses (native or composed, whichever this runtime selects). The Seal direction
// needs fixed randomness, which `hpke` does not take; the reference verifier checks it with
// hpke-js, and opens the full HPKE vector with hpke-noble.
async function seedChecks(c: Checks, label: string, seedHex: string, pkHex: string) {
  const pair = await importEncryptionPrivateSeed({ seed: fromHex(seedHex) });
  c.push(
    `${label}: seed -> public key`,
    pair.ok && toHex(await exportEncryptionPublicKey(pair.value.publicKey)) === pkHex,
  );
  const imported = await importEncryptionPublicKey(fromHex(pkHex));
  c.push(
    `${label}: public key round trip`,
    imported.ok && toHex(await exportEncryptionPublicKey(imported.value)) === pkHex,
  );
}

async function decapChecks(
  c: Checks,
  label: string,
  input: { readonly seedHex: string; readonly encHex: string; readonly ssHex: string },
) {
  const kem = HPKE.KEM_MLKEM768_X25519();
  const sk = await kem.DeserializePrivateKey(fromHex(input.seedHex), false);
  const ss = await kem.Decap(fromHex(input.encHex), sk, undefined);
  c.push(`${label}: decapsulation -> shared secret`, toHex(ss) === input.ssHex);
  const tampered = fromHex(input.encHex);
  tampered[0] = (tampered[0] ?? 0) ^ 0x01;
  const rejected = await kem.Decap(tampered, sk, undefined);
  c.push(`${label}: a tampered ciphertext gives another secret`, toHex(rejected) !== input.ssHex);
}

export async function xwingKatChecks(): Promise<CheckResult[]> {
  const c = new Checks();
  c.push("xwing-kat: three draft-11 vectors present", xwingVectors.length === 3);
  for (const [i, v] of xwingVectors.entries()) {
    c.push(`xwing-kat ${i}: the private key is the seed`, v.sk === v.seed);
    await seedChecks(c, `xwing-kat ${i}`, v.seed, v.pk);
    await decapChecks(c, `xwing-kat ${i}`, { seedHex: v.seed, encHex: v.ct, ssHex: v.ss });
  }
  for (const v of hpkePqVectors) {
    c.push("hpke-pq: KEM id 0x647a", v.kem_id === 0x647a);
    await seedChecks(c, "hpke-pq", v.skRm, v.pkRm);
    await decapChecks(c, "hpke-pq", { seedHex: v.skRm, encHex: v.enc, ssHex: v.shared_secret });
  }
  return c.results;
}
