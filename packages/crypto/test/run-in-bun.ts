import { Cshake256ShimError, installCshake256Shim } from "../bun/cshake256-shim.ts";
import { runAllChecks } from "./all-checks.ts";

declare const Bun: { readonly version: string } | undefined;

if (typeof Bun === "undefined") {
  throw new Error("Run this script with Bun (bun run test/run-in-bun.ts)");
}

console.log(`runtime: Bun ${Bun.version}`);
const shim = await installCshake256Shim();
console.log(`cSHAKE256: ${shim}`);

async function shimChecks(): Promise<{ readonly name: string; readonly ok: boolean }[]> {
  const digest = (algorithm: object, data: Uint8Array) =>
    crypto.subtle.digest(algorithm as AlgorithmIdentifier, data as BufferSource);
  const rejects = async (run: () => Promise<unknown>) => {
    try {
      await run();
      return false;
    } catch (error) {
      return error instanceof DOMException;
    }
  };
  const hex = (buffer: ArrayBuffer) =>
    [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const sha = await digest({ name: "SHA-256" }, new TextEncoder().encode("abc"));
  const odd = await digest(
    { name: "cSHAKE256", length: 136, outputLength: 136 },
    Uint8Array.from({ length: 200 }, (_, i) => i),
  );
  return [
    {
      name: "shim: other algorithms pass through",
      ok: hex(sha) === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    },
    {
      name: "shim: 136-bit output of a 200-byte message",
      ok: hex(odd) === "4ee1ca03272b05d3bfb1e1c79a967f823b",
    },
    {
      name: "shim: a customization string is refused",
      ok: await rejects(() =>
        digest(
          { name: "cSHAKE256", length: 256, customization: new Uint8Array(1) },
          new Uint8Array(0),
        ),
      ),
    },
    {
      name: "shim: a function name is refused",
      ok: await rejects(() =>
        digest(
          { name: "cSHAKE256", length: 256, functionName: new Uint8Array(1) },
          new Uint8Array(0),
        ),
      ),
    },
    {
      name: "shim: a missing length is refused",
      ok: await rejects(() => digest({ name: "cSHAKE256" }, new Uint8Array(0))),
    },
    {
      name: "shim: unequal lengths are refused",
      ok: await rejects(() =>
        digest({ name: "cSHAKE256", length: 256, outputLength: 512 }, new Uint8Array(0)),
      ),
    },
    {
      name: "shim: a length that is not whole bytes is refused",
      ok: await rejects(() => digest({ name: "cSHAKE256", length: 12 }, new Uint8Array(0))),
    },
    { name: "shim: the error type is exported", ok: typeof Cshake256ShimError === "function" },
  ];
}

const results = [...(shim === "installed" ? await shimChecks() : []), ...(await runAllChecks())];
for (const r of results.filter((x) => !x.ok)) {
  const detail = "detail" in r && r.detail !== undefined ? `  (${String(r.detail)})` : "";
  console.error(`FAIL  ${r.name}${detail}`);
}
const failed = results.filter((r) => !r.ok).length;
console.log(`${results.length - failed}/${results.length} passed`);
if (failed > 0) {
  throw new Error(`${failed} checks failed`);
}
