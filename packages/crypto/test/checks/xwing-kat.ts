import * as HPKE from "hpke";

import {
  exportEncryptionPublicKey,
  importEncryptionPrivateSeed,
  importEncryptionPublicKey,
  XWING_KNOWN_ANSWER,
  xwingKnownAnswerHolds,
} from "../../src/index.ts";
import hpkePqVectors from "../../test-vectors/hpke/hpke-pq-draft05-base-mlkem768x25519-hkdfsha256-chacha20poly1305.json" with { type: "json" };
import xwingVectors from "../../test-vectors/hpke/xwing-draft-connolly-cfrg-xwing-kem-11.json" with { type: "json" };
import { type CheckResult, Checks, fromHex, toHex } from "./support.ts";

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
  const [first] = xwingVectors;
  c.push(
    "xwing-kat: the runtime self-test carries draft-11 vector 0",
    first !== undefined &&
      XWING_KNOWN_ANSWER.seedHex === first.seed &&
      XWING_KNOWN_ANSWER.ciphertextHex === first.ct &&
      XWING_KNOWN_ANSWER.sharedSecretHex === first.ss,
  );
  c.push("xwing-kat: the runtime self-test passes", await xwingKnownAnswerHolds());
  const flipped = `${XWING_KNOWN_ANSWER.sharedSecretHex.slice(0, -2)}${XWING_KNOWN_ANSWER.sharedSecretHex.endsWith("00") ? "01" : "00"}`;
  c.push(
    "xwing-kat: the self-test fails on a wrong shared secret",
    !(await xwingKnownAnswerHolds({ ...XWING_KNOWN_ANSWER, sharedSecretHex: flipped })),
  );
  c.push(
    "xwing-kat: the self-test fails on a truncated ciphertext",
    !(await xwingKnownAnswerHolds({
      ...XWING_KNOWN_ANSWER,
      ciphertextHex: XWING_KNOWN_ANSWER.ciphertextHex.slice(0, -2),
    })),
  );
  c.push(
    "xwing-kat: the self-test fails on malformed hex",
    !(await xwingKnownAnswerHolds({ ...XWING_KNOWN_ANSWER, seedHex: "zz" })),
  );
  for (const v of hpkePqVectors) {
    c.push("hpke-pq: KEM id 0x647a", v.kem_id === 0x647a);
    await seedChecks(c, "hpke-pq", v.skRm, v.pkRm);
    await decapChecks(c, "hpke-pq", { seedHex: v.skRm, encHex: v.enc, ssHex: v.shared_secret });
  }
  return c.results;
}
