#!/usr/bin/env bun

import "./runtime-guard.ts";
import { Cshake256ShimError, installCshake256Shim } from "@maruhi/crypto/bun-shim";

import { runCli } from "./cli.ts";
import { liveLayer } from "./live.ts";

try {
  await installCshake256Shim();
} catch (error) {
  console.error(
    error instanceof Cshake256ShimError
      ? "maruhi: this runtime's SHAKE256 failed maruhi's known-answer check, so the keys cannot be used safely. Re-run on a supported Bun release"
      : "maruhi: could not prepare this runtime's cryptography. Re-run on a supported Bun release",
  );
  process.exit(1);
}

const exitCode = await runCli(process.argv.slice(2), liveLayer());
process.exit(exitCode);
