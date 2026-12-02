/**
 * What a facility emits, and what stops it being swapped afterwards.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  attributedQuantity, checkDerivation, generateKeyPair, signerFor, staticResolver,
  verifyReceipt, Witness, type AttributeRule, type KeyPair,
} from "volumetric-accounting";
import { FacilityNode } from "../src/node.js";
import { digestOf, issueEvent, issuePassport, proofFrom, refTo, withVolumetricProof }
  from "../src/credentials.js";

const CERT = "https://schemes.example.org/copper-mark/responsible-production";
const RULES: AttributeRule[] = [{
  attribute: CERT, kind: "mass-share", direction: "benefit",
  custodyModel: "mass-balance", apportionment: "elective", unit: "TNE",
  referenceCriteria: "https://schemes.example.org/copper-mark/coc-rules/v3",
}];
const witnessKey = generateKeyPair("did:web:witness.example.th#sig-2026");
const witness = new Witness(signerFor(witnessKey));
let n = 0;

function smelter() {
  const node = FacilityNode.create({
    dir: mkdtempSync(join(tmpdir(), "cred-")),
    register: `did:web:smelter-${++n}.example.th`,
  });
  node.registerObject.openPeriod({
    rules: RULES, balancingPeriod: { from: "2026-01-01", to: "2026-03-31" },
  });
  node.registerObject.receive({ attribute: [CERT], quantity: 900, unit: "TNE",
                                massBasis: "contained-dry", derivedFrom: "did:web:mine.example#9" });
  node.save();
  return node;
}

test("a passport states a fraction, an event states a volume, neither states the product", () => {
  const node = smelter();
  const passport = issuePassport(node, {
    batch: "cathode-2026q1-b14", product: "Copper cathode",
    massBasis: "contained-dry", issuedAt: "2026-02-14T00:00:00Z",
    claims: [{ attribute: CERT, massFraction: 0.4 }],
  });
  const event = issueEvent(node, {
    shipmentId: "urn:uuid:4417", quantity: 1000, unit: "TNE",
    passport: refTo(passport), product: "Copper cathode", batch: "cathode-2026q1-b14",
    destination: "did:web:buyer.example.jp", occurredAt: "2026-02-14T03:00:00Z",
  });

  assert.equal(passport.credentialSubject.idGranularity, "batch",
    "mass balance needs batch granularity, or binding the digest pins nothing");
  const claim = passport.credentialSubject.performanceClaim[0]!;
  assert.equal(claim.claimedPerformance[0]!.value, 0.4);
  const ev = event.credentialSubject[0]!;
  assert.equal(ev.quantityList[0]!.quantity, 1000);
  assert.equal(ev.bizStep, "shipping");
  assert.equal(ev.bizTransactionList[0]!.bizTransaction, "urn:uuid:4417",
    "the despatch advice both sides quote, with the entropy that makes it an edge token");
  assert.equal(ev.quantityList[0]!.epcClass, passport.credentialSubject.id,
    "the volume is stated against the batch the passport describes");
  assert.ok(!JSON.stringify(event).includes("0.4"),
    "the event carries no attributed figure: that is derived, not moved");
  assert.equal(ev.product.digestMultibase, digestOf(passport));

  // and the attributed figure follows from the two
  assert.equal(attributedQuantity(0.4, 1000), 400);
});

test("the entry binds both documents, so the facility's own book commits to them", () => {
  const node = smelter();
  const passport = issuePassport(node, {
    batch: "b1", product: "Copper cathode",
    issuedAt: "2026-02-14T00:00:00Z", claims: [{ attribute: CERT, massFraction: 0.5 }],
  });
  const event = issueEvent(node, {
    shipmentId: "urn:uuid:1", quantity: 500, unit: "TNE", passport: refTo(passport),
    product: "Copper cathode", batch: "b1",
    destination: "did:web:buyer.example.jp", occurredAt: "2026-02-14T03:00:00Z",
  });
  const { claim: entry } = node.registerObject.allocateDerived({
    attribute: CERT, volume: 500, fraction: 0.5, unit: "TNE", massBasis: "contained-dry",
    counterparty: "did:web:buyer.example.jp", shipmentId: "urn:uuid:1",
    passport: refTo(passport), event: refTo(event),
  });
  node.save();

  assert.equal(entry.quantity, 250, "half of five hundred");
  assert.equal(entry.passport!.digestMultibase, digestOf(passport));
  assert.deepEqual(checkDerivation(entry, {
    passportDigest: digestOf(passport), fraction: 0.5, volume: 500,
  }), []);

  // the substitution the digests exist to stop
  const swapped = issuePassport(node, {
    batch: "b1", product: "Copper cathode",
    issuedAt: "2026-02-14T00:00:00Z", claims: [{ attribute: CERT, massFraction: 0.95 }],
  });
  assert.equal(swapped.id, passport.id, "same address");
  assert.notEqual(digestOf(swapped), digestOf(passport), "different document");
  const found = checkDerivation(entry, {
    passportDigest: digestOf(swapped), fraction: 0.95, volume: 500,
  });
  assert.equal(found.length, 2);
  assert.match(found[0]!, /not the document it relied on/);
  assert.match(found[1]!, /carries 250, but 0.95 of 500 is 475/);
});

test("the proof rides on the event, and the secret does not", () => {
  const node = smelter();
  const passport = issuePassport(node, {
    batch: "b2", product: "Copper cathode",
    issuedAt: "2026-02-14T00:00:00Z", claims: [{ attribute: CERT, massFraction: 1 }],
  });
  const { claim: entry } = node.registerObject.allocateDerived({
    attribute: CERT, volume: 100, fraction: 1, unit: "TNE",
    counterparty: "did:web:buyer.example.jp", shipmentId: "urn:uuid:2",
    passport: refTo(passport),
  });
  node.save();
  const head = node.seal((s, proofFrom_) => witness.countersign(s, proofFrom_));
  const event = withVolumetricProof(
    issueEvent(node, { shipmentId: "urn:uuid:2", quantity: 100, unit: "TNE",
                       passport: refTo(passport), product: "Copper cathode", batch: "b2",
                       destination: "did:web:buyer.example.jp",
                       occurredAt: "2026-02-14T03:00:00Z" }) as Record<string, unknown>,
    node, entry.sequence, head);

  const wire = JSON.stringify(event);
  assert.ok(wire.includes("volumetricProof"));
  assert.ok(!wire.includes("leafSecret"),
    "an event gets forwarded, and the secret opens every future digest row");
  assert.ok(!wire.includes("sumPaths"), "the totals do not exist yet");

  const proof = proofFrom(JSON.parse(wire))!;
  const resolve = staticResolver([
    { verificationMethod: node.verificationMethod, publicKey: node.publicKey,
      privateKey: node.publicKey } as unknown as KeyPair, witnessKey]);
  const check = verifyReceipt(proof, resolve);
  assert.ok(check.leafRebuilds && check.foldsToHead && check.head.signedByRegister,
    "and it still proves the entry is in the book");
  assert.equal(check.sums.length, 0, "with no total, which is the honest state at a movement");
});

test("the bundle carries what the event could not", () => {
  const node = smelter();
  const passport = issuePassport(node, {
    batch: "b3", product: "Copper cathode",
    issuedAt: "2026-02-14T00:00:00Z", claims: [{ attribute: CERT, massFraction: 1 }],
  });
  node.registerObject.allocateDerived({
    attribute: CERT, volume: 100, fraction: 1, unit: "TNE",
    counterparty: "did:web:buyer.example.jp", passport: refTo(passport),
  });
  node.registerObject.closePeriod();
  node.save();
  node.seal((s, p) => witness.countersign(s, p));

  const bundle = node.bundle();
  const r = bundle.receipts[0]!;
  assert.ok(r.leafSecret, "the secret arrives here");
  assert.equal(r.sumPaths?.length, 1, "and so does the total");
  assert.equal(r.sumPaths![0]!.total, 100);
});

test("a second despatch does not get a proof against the first head", () => {
  // The head signed at the first shipment cannot carry an inclusion proof for
  // an entry appended after it. Reusing it was a bug waiting for a facility
  // that ships twice in a period, which is every facility.
  const node = smelter();
  const sequences: number[] = [];
  for (const n of [1, 2]) {
    const passport = issuePassport(node, {
      batch: `b${n}0`, product: "Copper cathode",
      issuedAt: "2026-02-14T00:00:00Z", claims: [{ attribute: CERT, massFraction: 1 }],
    });
    const { claim: entry } = node.registerObject.allocateDerived({
      attribute: CERT, volume: 50, fraction: 1, unit: "TNE",
      counterparty: "did:web:buyer.example.jp", shipmentId: `urn:uuid:rep-${n}`,
      passport: refTo(passport),
    });
    node.save();
    sequences.push(entry.sequence);
    const event = withVolumetricProof(
      issueEvent(node, { shipmentId: `urn:uuid:rep-${n}`, quantity: 50, unit: "TNE",
                         passport: refTo(passport), product: "Copper cathode", batch: `b${n}0`,
                         destination: "did:web:buyer.example.jp",
                         occurredAt: "2026-02-14T03:00:00Z" }) as Record<string, unknown>,
      node, entry.sequence, node.headCovering(entry.sequence));

    const resolve = staticResolver([
      { verificationMethod: node.verificationMethod, publicKey: node.publicKey,
        privateKey: node.publicKey } as unknown as KeyPair]);
    const check = verifyReceipt(proofFrom(event)!, resolve);
    assert.ok(check.leafRebuilds && check.foldsToHead, `shipment ${n} does not prove`);
  }
  assert.notEqual(sequences[0], sequences[1]);
  assert.ok(node.heads.length >= 2, "and the second one needed a head of its own");
});

test("a passport states qualities and no quantity at all", () => {
  // The division only works if it is kept. A passport that also stated the
  // batch tonnage would let a reader compute the attributed figure from the
  // passport alone, which is the confusion the split exists to remove: a batch
  // is not a consignment, and how much moved is the event's business.
  const node = smelter();
  const passport = issuePassport(node, {
    batch: "b-qualities", product: "Copper cathode", massBasis: "contained-dry",
    issuedAt: "2026-02-14T00:00:00Z",
    claims: [{ attribute: CERT, massFraction: 0.75 }],
  });
  const subject = passport.credentialSubject as Record<string, unknown>;
  assert.equal(subject["dimensions"], undefined, "no weight on the passport");
  assert.ok(!("mass" in subject), "and no mass either");

  const claim = (subject["performanceClaim"] as Record<string, unknown>[])[0]!;
  const performance = (claim["claimedPerformance"] as Record<string, unknown>[])[0]!;
  assert.equal(performance["value"], 0.75);
  assert.equal(performance["unit"], "C62", "a fraction, not a tonnage");
  assert.equal(performance["massBasis"], "contained-dry",
    "the basis travels with the fraction, because a share of a batch is a share of something measured");

  // Nothing anywhere in it is a quantity of material.
  assert.ok(!/TNE|KGM/.test(JSON.stringify(passport)),
    "a mass unit anywhere in a passport is the thing this test exists to catch");
});
