/**
 * Two facilities, trading.
 *
 * The point of this phase: two nodes exchange goods and a receipt, and the
 * buyer verifies against the seller's published surface without the seller
 * being asked anything.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createPublicKey, generateKeyPair, signerFor, staticResolver, verifyReceipt,
  verifyBundle, verifyProof, Witness, type AttributeRule, type KeyPair,
} from "volumetric-accounting";
import { FacilityNode } from "../src/node.js";
import { refTo, type DocumentRef } from "../src/credentials.js";

const CERT = "https://schemes.example.org/copper-mark/responsible-production";
const RULES: AttributeRule[] = [{
  attribute: CERT, kind: "mass-share", direction: "benefit",
  custodyModel: "mass-balance", apportionment: "elective", unit: "TNE",
}];

const witnessKey = generateKeyPair("did:webvh:witness.example.th:aggregator#sig-2026");
const witness = new Witness(signerFor(witnessKey));

/**
 * A bound passport reference, as a claim-bearing allocation now needs one.
 *
 * The document has to exist and the facility has to keep it, or the digest
 * binds nothing. This helper used to return a digest over the batch name, so
 * every claim in these tests bound a passport nothing had issued; the audit
 * check that resolves bindings against retained documents found it at once.
 */
function passportFor(node: FacilityNode, batch: string): DocumentRef {
  const dpp: Record<string, unknown> = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["DigitalProductPassport", "VerifiableCredential"],
    id: `https://example.th/dpp/${batch}`,
    issuer: { type: ["Party"], id: node.register },
    credentialSubject: { type: ["Product"], batchNumber: batch, idGranularity: "batch" },
  };
  node.rememberPassport(dpp);
  return refTo(dpp as { id: string });
}

function dir(): string { return mkdtempSync(join(tmpdir(), "facility-")); }

function determinism(seed: number) {
  let t = 0, r = seed;
  return {
    now: () => `2026-02-${String(Math.min(++t, 28)).padStart(2, "0")}T00:00:00Z`,
    random: (n: number) => { const b = new Uint8Array(n); b.fill(++r % 251); return b; },
  };
}

/**
 * A fresh facility each time, with its own identity.
 *
 * One witness serves all of them, which is the real deployment shape: an
 * aggregator countersigns thousands of registers and keeps one line of state
 * per register. Reusing an identity across two different books is equivocation,
 * and the witness refuses it — which it did, when this harness first tried.
 */
let facilities = 0;
function smelter(d = dir(), register = `did:web:smelter-${++facilities}.example.th`) {
  const node = FacilityNode.create({ dir: d, register, ...determinism(1) });
  node.registerObject.openPeriod({
    rules: RULES, balancingPeriod: { from: "2026-01-01", to: "2026-03-31" },
    witnesses: [witnessKey.verificationMethod],
  });
  node.registerObject.receive({ attribute: [CERT], quantity: 900, unit: "TNE",
                                massBasis: "contained-dry", derivedFrom: "did:web:mine.example.cl#9" });
  node.registerObject.writeOff({ attribute: [CERT], quantity: 18, unit: "TNE", reason: "process-loss" });
  node.save();
  return node;
}

test("a facility persists and reloads by replaying its own book", () => {
  const d = dir();
  const node = smelter(d);
  const before = node.entries.length;
  const again = FacilityNode.open({ dir: d, register: node.register });
  assert.equal(again.entries.length, before);
  assert.deepEqual(again.entries.map((e) => e.type), node.entries.map((e) => e.type));
  assert.equal(again.registerObject.head().root, node.registerObject.head().root,
    "the same book rebuilds to the same root");
});

test("a book edited after sealing no longer folds to the head it was sealed under", () => {
  const d = dir();
  const node = smelter(d);
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  const sealed = node.heads[0]!.root;

  const state = JSON.parse(readFileSync(join(d, "state.json"), "utf8"));
  state.entries[1].quantity = 9000;                    // a bigger delivery, after the fact
  writeFileSync(join(d, "state.json"), JSON.stringify(state));

  const reloaded = FacilityNode.open({ dir: d, register: node.register });
  assert.notEqual(reloaded.registerObject.head().root, sealed,
    "the entries no longer produce the root that was signed");
  const report = reloaded.auditReport([witnessKey]);
  assert.ok(report.findings.some((f) => f.invariant === "head-folds"),
    "and the audit says so rather than the file merely looking different");
});

test("the published surface is public entries and nothing else", () => {
  const node = smelter();
  for (const q of [9, 171]) {
    node.registerObject.allocate({ attribute: [CERT], quantity: q, unit: "TNE",
                                   massBasis: "contained-dry",
                                   counterparty: "did:web:buyer.example.jp",
                                   passport: passportFor(node, `b-${q}`) });
  }
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  node.registerObject.closePeriod();
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));

  const out = dir();
  const written = node.publish(out, "https://smelter.ppcoc.trade-commons.org");
  assert.ok(written.includes(".well-known/did.json"));
  assert.ok(written.includes("heads/latest.json"));
  assert.ok(written.includes("linkset.json"));

  const entryFiles = written.filter((w) => w.startsWith("entries/"));
  assert.equal(entryFiles.length, 2, "one sum root and one list commitment");
  for (const f of entryFiles) {
    const e = JSON.parse(readFileSync(join(out, f), "utf8"));
    assert.ok(e.type === "sum-root" || e.type === "list-commitment",
      `${f} is a ${e.type}, which is not public by rule`);
  }
  // nothing about an allocation reaches the surface
  const all = written.map((f) => readFileSync(join(out, f), "utf8")).join("");
  assert.ok(!all.includes("did:web:buyer.example.jp"),
    "no counterparty appears anywhere in what is published");
});

test("a buyer verifies its receipt against what the seller published, asking nothing", () => {
  const seller = smelter();
  const sale = seller.registerObject.allocate({
    attribute: [CERT], quantity: 9, unit: "TNE", massBasis: "contained-dry",
    counterparty: "did:web:capacitor-maker.example.jp", shipmentId: "urn:uuid:4417",
    passport: passportFor(seller, "b-9"),
  });
  seller.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  seller.registerObject.closePeriod();
  seller.seal((s, proofFrom) => witness.countersign(s, proofFrom));

  const out = dir();
  seller.publish(out, "https://smelter.ppcoc.trade-commons.org");
  const receipt = seller.receiptFor(sale.sequence);

  // The buyer has the receipt and the seller's published DID document. Nothing else.
  const did = JSON.parse(readFileSync(join(out, ".well-known/did.json"), "utf8"));
  const pub = createPublicKey(did.verificationMethod[0].publicKeyPem);
  const resolve = staticResolver([
    { verificationMethod: did.verificationMethod[0].id, publicKey: pub,
      privateKey: pub } as unknown as KeyPair,
    witnessKey,
  ]);

  const check = verifyReceipt(receipt, resolve);
  assert.ok(check.leafRebuilds && check.foldsToHead, "its own entry is in the seller's book");
  assert.ok(check.head.signedByRegister);
  assert.deepEqual(check.head.validWitnesses, [witnessKey.verificationMethod]);
  assert.equal(check.sums[0]!.total, 9, "the only certified sale this quarter");
  assert.equal(check.sums[0]!.ownDigestMatches, true);
  assert.ok(check.ok);
});

test("the buyer writes its own entry, which is what lets it sell onward", () => {
  const seller = smelter();
  const sale = seller.registerObject.allocate({
    attribute: [CERT], quantity: 9, unit: "TNE", massBasis: "contained-dry",
    counterparty: "did:web:capacitor-maker.example.jp", shipmentId: "urn:uuid:4417",
    passport: passportFor(seller, "b-9"),
  });
  seller.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  const receipt = seller.receiptFor(sale.sequence);

  const buyer = FacilityNode.create({
    dir: dir(), register: "did:web:capacitor-maker.example.jp", ...determinism(99),
  });
  buyer.registerObject.openPeriod({ rules: RULES, balancingPeriod: { from: "a", to: "b" } });
  const inbound = buyer.registerObject.receive({
    attribute: [CERT], quantity: 9, unit: "TNE", massBasis: "contained-dry",
    derivedFrom: `${seller.register}#${sale.sequence}`,
    shipmentId: "urn:uuid:4417",
  });
  assert.equal(inbound.derivedFrom, `${seller.register}#${sale.sequence}`);
  assert.equal(buyer.registerObject.available([CERT]), 9,
    "and now it has a holding to sell onward from");
  assert.ok(verifyReceipt(receipt, staticResolver([
    { verificationMethod: seller.verificationMethod, publicKey: seller.publicKey,
      privateKey: seller.publicKey } as unknown as KeyPair, witnessKey])).ok);
});

test("the period bundle verifies offline against the final head", () => {
  const node = smelter();
  for (const q of [9, 171, 140]) {
    node.registerObject.allocate({ attribute: [CERT], quantity: q, unit: "TNE",
                                   counterparty: `did:web:buyer-${q}.example`,
                                   passport: passportFor(node, `b-${q}`) });
  }
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  node.registerObject.closePeriod();
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));

  const bundle = node.bundle();
  assert.equal(bundle.receipts.length, 3);
  const resolve = staticResolver([
    { verificationMethod: node.verificationMethod, publicKey: node.publicKey,
      privateKey: node.publicKey } as unknown as KeyPair, witnessKey]);
  const check = verifyBundle(bundle, resolve);
  assert.ok(check.connected);
  assert.ok(check.ok);
});

test("the node audits itself clean", () => {
  const node = smelter();
  node.registerObject.allocate({ attribute: [CERT], quantity: 882, unit: "TNE",
                                 counterparty: "did:web:buyer.example",
                                 passport: passportFor(node, "b-882") });
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  node.registerObject.closePeriod();
  node.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  const report = node.auditReport([witnessKey]);
  assert.deepEqual(report.findings, [], JSON.stringify(report.findings, null, 1));
});

test("several witnesses countersign one head, not a head each", () => {
  const secondKey = generateKeyPair("did:webvh:witness.example.cl:aggregator#sig-2026");
  const second = new Witness(signerFor(secondKey));
  const node = smelter();

  const head = node.seal([
    (s, proofFrom) => witness.countersign(s, proofFrom),
    (s, proofFrom) => second.countersign(s, proofFrom),
  ]);

  // Asking each witness in turn used to mean a `seal` each, which re-signs the
  // statement and appends a new head, so the proofs landed on different heads
  // and no single one carried the set a holder was told to expect.
  assert.equal(node.heads.length, 1, "one seal, one head");
  assert.deepEqual(
    head.witnessProofs.map((p) => p.verificationMethod).sort(),
    [witnessKey.verificationMethod, secondKey.verificationMethod].sort());

  const resolve = staticResolver([witnessKey, secondKey]);
  for (const p of head.witnessProofs) {
    assert.ok(verifyProof(head, p, resolve), `${p.verificationMethod} signed the head it sits on`);
  }
});

test("a single countersigner still works, and the same witness twice is not two proofs", () => {
  const node = smelter();
  const head = node.seal((s, proofFrom) => witness.countersign(s, proofFrom));
  assert.equal(head.witnessProofs.length, 1, "the one-witness form is unchanged");

  const again = smelter();
  const twice = again.seal([
    (s, proofFrom) => witness.countersign(s, proofFrom),
    (s, proofFrom) => witness.countersign(s, proofFrom),
  ]);
  assert.equal(twice.witnessProofs.length, 1, "countersign is idempotent per verification method");
});
