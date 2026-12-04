/**
 * Persistence: one directory per facility, JSON on disk.
 *
 * Local files now and an object store later, which is the same shape either
 * way. What matters is that a facility's own directory is the only thing it
 * writes to and the only thing it reads from, so loose coupling is a property
 * of the layout rather than a promise.
 */
import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Entry } from "volumetric-accounting";

export interface Persisted {
  readonly register: string;
  readonly entries: readonly Entry[];
  /** Sequence to hex, kept beside the entries because a leaf cannot be rebuilt without them. */
  readonly nonces: Readonly<Record<string, string>>;
  readonly secrets: Readonly<Record<string, string>>;
  readonly heads: readonly unknown[];
  /** The passports this facility issued, which it holds like any other issuer. */
  readonly passports?: readonly unknown[];
  /**
   * The documents this facility was handed and kept.
   *
   * An event is never published, so an inbound entry that cites one by digest
   * is uncheckable unless the holder retains the document. That makes retention
   * part of the record rather than good housekeeping.
   */
  readonly retained?: readonly unknown[];
  /**
   * Attestations issued about this facility, which it publishes.
   *
   * Opposite disclosure rule from `retained`: a retained event names a
   * counterparty, an attestation names only this facility.
   */
  readonly attestations?: readonly unknown[];
  readonly keys: { readonly verificationMethod: string; readonly privateKeyPem: string;
                   readonly publicKeyPem: string };
}

export function write(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
}

export function read<T>(path: string): T | undefined {
  return existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as T) : undefined;
}

export const statePath = (dir: string) => join(dir, "state.json");
