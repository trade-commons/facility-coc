/**
 * The shell walkthrough, as a test.
 *
 * Everything the sandbox will do to a facility goes through this, so it has to
 * work headlessly. The last case is the one that matters: a buyer verifies
 * holding nothing but its receipt and two published DID documents.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const CLI = join(fileURLToPath(new URL("../src/cli.js", import.meta.url)));
const CERT = "https://schemes.example.org/copper-mark/responsible-production";
const WDID = "did:web:witness.example.th#sig-2026";

function run(...args: string[]): string {
  return execFileSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}
function runFails(...args: string[]): string {
  try {
    execFileSync(process.execPath, [CLI, ...args], { encoding: "utf8", stdio: "pipe" });
    throw new Error("expected a non-zero exit");
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; status?: number };
    assert.notEqual(err.status, 0);
    return `${err.stdout ?? ""}${err.stderr ?? ""}`;
  }
}
const dir = () => mkdtempSync(join(tmpdir(), "cli-"));

/** A passport for the batch being shipped, since a claim needs one. */
function passport(s: string, batch: string, quantity: number, fraction = 1): string {
  const file = join(s, `dpp-${batch}.json`);
  run("passport", s, "--batch", batch, "--product", "Copper cathode",
      "--quantity", String(quantity), "--attribute", CERT,
      "--fraction", String(fraction), "--out", file);
  return file;
}

function smelter() {
  const w = dir(), s = dir(), out = dir();
  run("witness-init", join(w, "witness-key.json"));
  run("witness-did", join(w, "witness-key.json"), "--did", WDID, "--out", join(w, "did.json"));
  run("init", s, "--register", `did:web:smelter-${Math.random().toString(36).slice(2, 8)}.example.th`);
  run("open-period", s, "--attribute", CERT, "--witness", WDID);
  run("receive", s, "--quantity", "900", "--attribute", CERT,
      "--basis", "contained-dry", "--derived-from", "did:web:mine.example.cl#9");
  run("write-off", s, "--quantity", "18", "--attribute", CERT, "--reason", "process-loss");
  return { w, s, out };
}

const seal = (w: string, s: string) =>
  run("seal", s, "--witness-store", join(w, "state.json"), "--witness-did", WDID);

test("a facility can be driven entirely from a shell", () => {
  const { w, s } = smelter();
  run("allocate", s, "--quantity", "9", "--attribute", CERT,
      "--to", "did:web:buyer.example.jp", "--passport", passport(s, "b9", 9));
  assert.match(seal(w, s), /head \w{16} at 4 entries, 1 witness/);
  assert.match(run("close", s), /sum-root .* total 9 over 1 leaves/);
  const status = run("status", s);
  assert.match(status, /entries\s+7/);
  assert.match(status, /findings\s+0/);
});

test("the node refuses to ship what it does not hold, and says why", () => {
  const { s } = smelter();
  const out = runFails("allocate", s, "--quantity", "1000", "--attribute", CERT,
                       "--to", "did:web:buyer.example.jp",
                       "--passport", passport(s, "b1000", 1000));
  assert.match(out, /882 available/);
  assert.match(out, /Nothing ships until there is a holding to draw it from/);
});

test("and refuses a claim with no passport behind it", () => {
  const { s } = smelter();
  const out = runFails("allocate", s, "--quantity", "9", "--attribute", CERT,
                       "--to", "did:web:buyer.example.jp");
  assert.match(out, /needs --passport/);
  assert.match(out, /a statement about a product, not about this entry/);
});

test("a claim-free movement needs no passport", () => {
  const { s } = smelter();
  const out = run("allocate", s, "--quantity", "9", "--to", "did:web:buyer.example.jp");
  assert.match(out, /allocation 9 TNE/);
});

test("ship issues the event, derives the figure and attaches the proof", () => {
  const { w, s, out } = smelter();
  // A blend needs uncertified material to blend with, and the facility has to
  // actually hold it: 400 tonnes of claim on a 1000 tonne movement means 600
  // tonnes of something else left the gate.
  run("receive", s, "--quantity", "600", "--basis", "contained-dry");
  const file = join(out, "event.json");
  const printed = run("ship", s, "--quantity", "1000", "--to", "did:web:buyer.example.jp",
                      "--attribute", CERT, "--fraction", "0.4", "--shipment", "urn:uuid:9",
                      "--passport", passport(s, "b-ship", 1000, 0.4), "--out", file);
  assert.match(printed, /allocation 400 TNE/, "0.4 of 1000, derived rather than passed in");
  assert.match(printed, /unclaimed 600/, "and the rest of the volume is in the book too");

  const event = JSON.parse(readFileSync(file, "utf8"));
  const ev = event.credentialSubject[0];
  assert.equal(ev.quantityList[0].quantity, 1000, "the event moves the volume");
  assert.equal(ev.bizTransactionList[0].bizTransaction, "urn:uuid:9",
    "and quotes the despatch advice the buyer will quote back");
  assert.ok(ev.volumetricProof, "with the proof attached");
  assert.ok(!JSON.stringify(event).includes("leafSecret"),
    "and without the secret, because an event gets forwarded");
  seal(w, s);
});

test("a blend the facility cannot physically cover is refused", () => {
  // The claim is affordable and the movement is not. A book that recorded only
  // the attributed 400 would let a facility ship 1000 tonnes it does not have.
  const { s, out } = smelter();
  const refused = runFails("ship", s, "--quantity", "1000", "--to", "did:web:buyer.example.jp",
                           "--attribute", CERT, "--fraction", "0.4", "--shipment", "urn:uuid:10",
                           "--passport", passport(s, "b-blend", 1000, 0.4),
                           "--out", join(out, "nope.json"));
  assert.match(refused, /600 requested against 482 available/,
    "the claim came out of certified stock, and there is nothing left for the rest");
});

test("a buyer verifies with the receipt and the published DID documents alone", () => {
  const { w, s, out } = smelter();
  run("allocate", s, "--quantity", "9", "--attribute", CERT,
      "--to", "did:web:buyer.example.jp", "--passport", passport(s, "b9", 9));
  run("allocate", s, "--quantity", "873", "--attribute", CERT,
      "--to", "did:web:other.example", "--passport", passport(s, "b873", 873));
  seal(w, s);
  run("close", s);
  seal(w, s);
  run("publish", s, "--out", out, "--origin", "https://smelter.ppcoc.trade-commons.org");
  run("receipt", s, "--entry", "4", "--out", join(out, "receipt.json"));

  const verified = run("verify", join(out, "receipt.json"),
                       "--did", join(out, ".well-known/did.json"),
                       "--witness-did-doc", join(w, "did.json"));
  assert.match(verified, /ok {4}leaf rebuilds/);
  assert.match(verified, /ok {4}folds to head/);
  assert.match(verified, /ok {4}head signed/);
  assert.match(verified, /totals 882/);
  assert.match(verified, /verified/);
});

test("a tampered receipt does not verify, and the exit code says so", () => {
  const { w, s, out } = smelter();
  run("allocate", s, "--quantity", "9", "--attribute", CERT,
      "--to", "did:web:buyer.example.jp", "--passport", passport(s, "b9", 9));
  seal(w, s);
  run("publish", s, "--out", out, "--origin", "https://x.example");
  run("receipt", s, "--entry", "4", "--out", join(out, "receipt.json"));
  const r = JSON.parse(readFileSync(join(out, "receipt.json"), "utf8"));
  r.entry.quantity = 900;
  writeFileSync(join(out, "receipt.json"), JSON.stringify(r));
  const failed = runFails("verify", join(out, "receipt.json"),
                          "--did", join(out, ".well-known/did.json"));
  assert.match(failed, /FAIL {2}folds to head/);
  assert.match(failed, /did not verify/);
});

test("the published surface carries no counterparty", () => {
  const { w, s, out } = smelter();
  run("allocate", s, "--quantity", "9", "--attribute", CERT,
      "--to", "did:web:secret-buyer.example", "--passport", passport(s, "b9", 9));
  seal(w, s);
  run("close", s);
  seal(w, s);
  const files = run("publish", s, "--out", out, "--origin", "https://x.example").trim().split("\n");
  const all = files.map((f) => readFileSync(f, "utf8")).join("");
  assert.ok(!all.includes("secret-buyer"), "a customer identity must never reach the surface");
  assert.ok(files.some((f) => f.endsWith("linkset.json")));
});

test("audit reports an unresolvable witness as unchecked rather than forged", () => {
  const { w, s } = smelter();
  seal(w, s);
  const report = runFails("audit", s);
  assert.match(report, /did not resolve, so it could not be checked/);
  assert.ok(!/forged/.test(report), "an absent key is not an attack");
});
