/**
 * What a facility emits: a passport, an event, and the proof that rides on it.
 *
 * The division is the protocol's, not this toolkit's. A passport says what is
 * claimed of a product. An event says how much moved. The attributed figure is
 * the product of the two and belongs to neither, which is why the register
 * derives it and binds both documents by digest.
 *
 * There is no receipt credential. Asking a business to adopt a new type is a
 * barrier, and everything a receipt carried fits in one of two places that
 * already exist.
 */
import { createHash } from "node:crypto";
import { canonicalise, issueReceipt, type Head, type Receipt } from "volumetric-accounting";
import type { FacilityNode } from "./node.js";

export interface DocumentRef {
  readonly id: string;
  readonly digestMultibase: string;
}

/** The digest that binds a document, over its canonical form. */
export function digestOf(credential: unknown): string {
  const bytes = new TextEncoder().encode(canonicalise(JSON.parse(JSON.stringify(credential))));
  return "z" + createHash("sha256").update(bytes).digest("base64url");
}

export function refTo(credential: { id: string }): DocumentRef {
  return { id: credential.id, digestMultibase: digestOf(credential) };
}

export interface ClaimedFraction {
  readonly attribute: string;
  /** Of this batch, the share that carries the claim. */
  readonly massFraction: number;
  readonly referenceCriteria?: string;
}

/**
 * A product passport, at batch granularity.
 *
 * Batch and not model, deliberately. Under mass balance the fraction is a fact
 * about this batch drawn from this pool, and binding the digest of a
 * model-level document pins nothing about a consignment.
 */
export function issuePassport(node: FacilityNode, p: {
  readonly batch: string;
  readonly product: string;
  readonly quantity: number;
  readonly unit: string;
  readonly massBasis?: string;
  readonly claims: readonly ClaimedFraction[];
  readonly issuedAt: string;
}) {
  return {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://vocabulary.uncefact.org/untp/dpp/0.7.0/",
    ],
    type: ["DigitalProductPassport", "VerifiableCredential"],
    id: `${node.register.replace(/^did:web:/, "https://")}/dpp/${p.batch}`,
    issuer: { type: ["CredentialIssuer"], id: node.register },
    validFrom: p.issuedAt,
    credentialSubject: {
      type: ["Product"],
      id: `${node.register.replace(/^did:web:/, "https://")}/batch/${p.batch}`,
      name: p.product,
      batchNumber: p.batch,
      idGranularity: "batch",
      producedAtFacility: node.register,
      dimensions: { weight: { value: p.quantity, unit: p.unit } },
      ...(p.massBasis ? { massBasis: p.massBasis } : {}),
      performanceClaim: p.claims.map((c) => ({
        type: ["Claim"],
        id: `${node.register.replace(/^did:web:/, "https://")}/claim/${p.batch}/${slug(c.attribute)}`,
        referenceCriteria: [{ type: ["Criterion"], id: c.attribute,
                              ...(c.referenceCriteria ? { name: c.referenceCriteria } : {}) }],
        claimedPerformance: [{
          metric: { type: ["PerformanceMetric"], id: c.attribute },
          // The fraction of this batch the claim covers, which is what the
          // attributed quantity is derived from.
          value: c.massFraction,
          unit: "C62",
        }],
      })),
    },
  };
}

/** A movement: how much, between whom, of which batch. No attributed quantity. */
export function issueEvent(node: FacilityNode, e: {
  readonly shipmentId: string;
  readonly quantity: number;
  readonly unit: string;
  readonly passport: DocumentRef;
  readonly destination: string;
  readonly occurredAt: string;
}) {
  return {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://vocabulary.uncefact.org/untp/dte/0.7.0/",
    ],
    type: ["DigitalTraceabilityEvent", "VerifiableCredential"],
    id: `${node.register.replace(/^did:web:/, "https://")}/dte/${e.shipmentId.split(":").pop()}`,
    issuer: { type: ["CredentialIssuer"], id: node.register },
    validFrom: e.occurredAt,
    credentialSubject: {
      type: ["TransactionEvent"],
      eventTime: e.occurredAt,
      shipmentId: e.shipmentId,
      sourceParty: node.register,
      destinationParty: e.destination,
      /** The volume that moved, and the batch it came from. Nothing attributed. */
      quantity: { value: e.quantity, unit: e.unit },
      product: e.passport,
    },
  };
}

/**
 * The volumetric proof, as an extension on the event.
 *
 * Everything here exists at the moment of movement. What does not — the sum
 * path, the published total and the per-leaf secret — arrives with the period
 * bundle instead, which is the only split that makes an event the right
 * carrier.
 */
export function withVolumetricProof(
  event: Record<string, unknown>, node: FacilityNode, sequence: number, head: Head,
): Record<string, unknown> {
  const proof = issueReceipt(node.registerObject, sequence, head, "movement");
  const subject = event["credentialSubject"] as Record<string, unknown>;
  return {
    ...event,
    "@context": [...(event["@context"] as string[]),
                 "https://vocabulary.uncefact.org/untp/volumetric-accounting/0.1/"],
    credentialSubject: {
      ...subject,
      volumetricProof: {
        type: ["VolumetricProof"],
        register: proof.register,
        entry: proof.entry,
        entryNonce: proof.entryNonce,
        leafIndex: proof.leafIndex,
        inclusionProof: proof.inclusionProof,
        head: proof.head,
        note: "the sum path and the per-leaf secret arrive with the period bundle",
      },
    },
  };
}

/** Pull the proof back out, in the shape a verifier expects. */
export function proofFrom(event: Record<string, unknown>): Receipt | undefined {
  const subject = event["credentialSubject"] as Record<string, unknown> | undefined;
  const p = subject?.["volumetricProof"] as Record<string, unknown> | undefined;
  if (!p) return undefined;
  return {
    register: p["register"] as string,
    entry: p["entry"] as Receipt["entry"],
    entryNonce: p["entryNonce"] as string,
    leafIndex: p["leafIndex"] as number,
    inclusionProof: p["inclusionProof"] as string[],
    head: p["head"] as Head,
  };
}

const slug = (uri: string) => String(uri).split("/").filter(Boolean).pop() ?? "claim";
