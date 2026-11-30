import type { WrappedDek } from "@maruhi/api-schema";
import { DekWrapExistsError } from "@maruhi/api-schema";
import { testEnvironmentId, testProjectId, testUserId } from "@maruhi/test-kit";
import { Effect } from "effect";
import { describe, expect, it } from "vite-plus/test";

import type { MaruhiClient } from "../src/api.ts";
import { registerWraps } from "../src/backfill.ts";

const wrapAt = (epoch: number): WrappedDek => ({
  suite: "maruhi/v2",
  epoch,
  recipientClass: "member",
  recipientUserId: testUserId("user-member-0002"),
  recipientEncPubDigestHex: "ab".repeat(32),
  encHex: "cd".repeat(1120),
  ciphertextHex: "ef".repeat(48),
  signatureHex: "00".repeat(64),
});

function clientRecording(sizes: number[], existsOnCall: number | null): MaruhiClient {
  return {
    deks: {
      register: (args: { readonly payload: { readonly deks: readonly WrappedDek[] } }) => {
        sizes.push(args.payload.deks.length);
        return sizes.length === existsOnCall
          ? Effect.fail(
              new DekWrapExistsError({
                epoch: 1_001,
                recipientUserId: "user-member-0002",
                storedRecipientEncPubDigestHex: "cd".repeat(32),
              }),
            )
          : Effect.succeed(undefined);
      },
    },
  } as unknown as MaruhiClient;
}

const register = (client: MaruhiClient) =>
  registerWraps(client, testProjectId("project-chunks"), testEnvironmentId("env-chunks"));

describe("registerWraps (requests stay within the server's wraps-per-request cap)", () => {
  it("sends at most 1,000 wraps per request, in order", async () => {
    const sizes: number[] = [];
    const deks = Array.from({ length: 2_345 }, (_v, index) => wrapAt(index + 1));
    const outcome = await Effect.runPromise(register(clientRecording(sizes, null))(deks));
    expect(outcome).toEqual({ kind: "ok" });
    expect(sizes).toEqual([1_000, 1_000, 345]);
  });

  it("stops at the first chunk the server answers DekWrapExists", async () => {
    const sizes: number[] = [];
    const deks = Array.from({ length: 2_500 }, (_v, index) => wrapAt(index + 1));
    const outcome = await Effect.runPromise(register(clientRecording(sizes, 2))(deks));
    expect(outcome).toEqual({ kind: "exists", storedRecipientEncPubDigestHex: "cd".repeat(32) });
    expect(sizes).toEqual([1_000, 1_000]);
  });
});
