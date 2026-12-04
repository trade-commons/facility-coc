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

/** A document named rather than bound. See `nameOf`. */
export interface EventRef {
  readonly id: string;
}

/** The digest that binds a document, over its canonical form. */
export function digestOf(credential: unknown): string {
  const bytes = new TextEncoder().encode(canonicalise(JSON.parse(JSON.stringify(credential))));
  return "z" + createHash("sha256").update(bytes).digest("base64url");
}

export function refTo(credential: { id: string }): DocumentRef {
  return { id: credential.id, digestMultibase: digestOf(credential) };
}

/**
 * Name a document without binding it.
 *
 * For an event, where a digest would be both unverifiable and circular: the
 * event carries the volumetric proof, the proof carries the entry, and the
 * entry references the event. See `Entry.event` in volumetric-accounting.
 */
export function nameOf(credential: { id: string }): EventRef {
  return { id: credential.id };
}

export interface ClaimedFraction {
  readonly attribute: string;
  /** Of this batch, the share that carries the claim. */
  readonly massFraction: number;
  readonly referenceCriteria?: string;
  /** The custody model and allocation rule the claim rests on. */
  readonly chainOfCustody?: {
    readonly method: string;
    readonly allocationRule?: string;
    readonly allocationRuleReference?: string;
  };
  /** How much of the claim's basis has conserved and audited provenance. */
  readonly provenanceCoverage?: {
    readonly coverageBasis: string;
    readonly auditedFraction: number;
    readonly declaredUnauditedFraction: number;
    readonly undeclaredFraction: number;
  };
}

/** The IRI a batch of product is known by, and what a movement event points at. */
export function productIri(node: FacilityNode, product: string, batch: string): string {
  const origin = node.register.replace(/^did:web:/, "https://");
  return `${origin}/product/${pathSlug(product)}/batch/${batch}`;
}

/**
 * A product passport, at batch granularity.
 *
 * Batch and not model, deliberately. Under mass balance the fraction is a fact
 * about this batch drawn from this pool, and binding the digest of a
 * model-level document pins nothing about a consignment. The mass basis says
 * what was weighed, for the same reason: the same batch as received, dried and
 * as contained metal is three numbers.
 */
export function issuePassport(node: FacilityNode, p: {
  readonly batch: string;
  readonly product: string;
  /**
   * The basis the claimed fractions are stated on.
   *
   * A share of a batch is a share of something measured. Two thirds by gross
   * weight and two thirds by contained dry metal are different claims, so the
   * basis travels with the fraction. No mass does: how much moved is the
   * movement event's business.
   */
  readonly massBasis?: string;
  readonly claims: readonly ClaimedFraction[];
  readonly issuedAt: string;
}) {
  const origin = node.register.replace(/^did:web:/, "https://");
  const subject = productIri(node, p.product, p.batch);
  const dpp = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://vocabulary.uncefact.org/untp/0.8.0/context/",
    ],
    type: ["DigitalProductPassport", "VerifiableCredential"],
    id: `${origin}/dpp/${p.batch}`,
    issuer: { type: ["Party"], id: node.register },
    validFrom: p.issuedAt,
    credentialSubject: {
      type: ["Product"],
      id: subject,
      name: p.product,
      batchNumber: p.batch,
      idGranularity: "batch",
      producedAtFacility: node.register,
      performanceClaim: p.claims.map((c) => ({
        type: ["Claim"],
        id: `${origin}/claim/${p.batch}/${slug(c.attribute)}`,
        referenceCriteria: [{
          type: ["Criterion"], id: c.attribute,
          ...(c.referenceCriteria ? { name: c.referenceCriteria } : {}),
        }],
        ...(c.chainOfCustody ? { chainOfCustody: c.chainOfCustody } : {}),
        ...(c.provenanceCoverage ? { provenanceCoverage: c.provenanceCoverage } : {}),
        claimedPerformance: [{
          metric: { type: ["PerformanceMetric"], id: c.attribute },
          // The share of this batch the claim covers, which is what the
          // attributed quantity is derived from. A fraction, hence C62.
          value: c.massFraction,
          unit: "C62",
          ...(p.massBasis ? { massBasis: p.massBasis } : {}),
        }],
      })),
    },
  };
  node.rememberPassport(dpp);
  return dpp;
}

/**
 * A movement, as the traceability event the parties already exchange.
 *
 * An EPCIS object event with a `shipping` business step, which is what UNTP
 * carries. The volume sits in `quantityList` against the batch IRI the
 * passport is about, so a reader resolves one from the other. The despatch
 * advice in `bizTransactionList` is the high-entropy identifier both sides
 * quote, which is what lets two independently published records be matched.
 *
 * No attributed figure appears anywhere here, because it is the product of
 * this volume and the passport's fraction and belongs to neither document.
 */
export function issueEvent(node: FacilityNode, e: {
  readonly shipmentId: string;
  readonly quantity: number;
  readonly unit: string;
  readonly passport: DocumentRef;
  readonly product: string;
  readonly batch: string;
  readonly destination: string;
  readonly occurredAt: string;
}) {
  const origin = node.register.replace(/^did:web:/, "https://");
  return {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://vocabulary.uncefact.org/untp/0.8.0/context/",
    ],
    type: ["DigitalTraceabilityEvent", "VerifiableCredential"],
    id: `${origin}/dte/${e.shipmentId.split(":").pop()}`,
    issuer: { type: ["Party"], id: node.register },
    validFrom: e.occurredAt,
    credentialSubject: [{
      type: "ObjectEvent",
      eventID: `${origin}/events/${e.shipmentId.split(":").pop()}`,
      eventTime: e.occurredAt,
      action: "OBSERVE",
      bizStep: "shipping",
      disposition: "in_transit",
      quantityList: [{
        epcClass: productIri(node, e.product, e.batch),
        quantity: e.quantity,
        uom: e.unit,
      }],
      sourceList: [{ type: "possessing_party", source: node.register }],
      destinationList: [{ type: "possessing_party", destination: e.destination }],
      // High entropy, so the identifier is also the edge token: two records
      // joinable by whoever holds both and by nobody holding neither.
      bizTransactionList: [{ type: "desadv", bizTransaction: e.shipmentId }],
      product: e.passport,
    }],
  };
}

export function withVolumetricProof(
  event: Record<string, unknown>, node: FacilityNode, sequence: number, head: Head,
): Record<string, unknown> {
  const proof = issueReceipt(node.registerObject, sequence, head, "movement");
  // The subject of a traceability event is a list of events, so the proof goes
  // on the one it is about rather than beside them.
  const subjects = event["credentialSubject"] as Record<string, unknown>[];
  const [first, ...rest] = subjects;
  return {
    ...event,
    "@context": [...(event["@context"] as string[]),
                 "https://vocabulary.uncefact.org/untp/volumetric-accounting/0.1/"],
    credentialSubject: [{
      ...first,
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
    }, ...rest],
  };
}

/** Pull the proof back out, in the shape a verifier expects. */
export function proofFrom(event: Record<string, unknown>): Receipt | undefined {
  const subjects = event["credentialSubject"] as Record<string, unknown>[] | undefined;
  const subject = Array.isArray(subjects) ? subjects.find((s) => s["volumetricProof"]) : subjects;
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

/** A product name as a path segment, since the IRI is what a reader resolves. */
const pathSlug = (name: string) =>
  String(name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "product";

/** What a facility is, in the terms the facility record already has. */
export interface FacilityProfile {
  readonly name: string;
  readonly description?: string;
  /** Process categories, as a classification would carry them. */
  readonly types: readonly string[];
  readonly location: string;
  readonly country?: { readonly code: string; readonly name: string };
  readonly material: string;
  /** Conformity credentials, as links out. */
  readonly conformity: readonly string[];
  readonly disclosedSuppliers?: readonly string[];
}

/**
 * The facility record, as a checkpoint on a continuous log.
 *
 * Everything volumetric here is derived from the register rather than passed
 * in, because that is what makes the record a statement about the book rather
 * than a second copy of it. The profile is the part a register cannot know.
 *
 * The four additions to the facility model are the ones proposed in
 * `dfr-volumetric-extension.md`: the declared method and witness set, the
 * period's closing head, a commitment beside each published total, and the
 * inbound commitment with its evidence profile. A reader with none of them
 * still has an ordinary facility record.
 */
export function issueFacilityRecord(node: FacilityNode, p: FacilityProfile & {
  readonly issuedAt: string;
  /** The record this one follows, so the series self-links. */
  readonly supersedes?: string;
}) {
  const reg = node.registerObject;
  const origin = node.register.replace(/^did:web:/, "https://");
  const open = reg.entries.find((e) => e.type === "period-open");
  const closed = reg.lastClosedPeriod();
  const head = closed
    ? node.heads.find((h) => h.treeSize >= closed.to) ?? node.heads[node.heads.length - 1]
    : node.heads[node.heads.length - 1];
  const sumRoots = reg.entries.filter((e) => e.type === "sum-root");
  const lists = reg.entries.filter((e) => e.type === "list-commitment");
  const period = open?.balancingPeriod;

  return {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://vocabulary.uncefact.org/untp/dfr/0.8.0/",
      "https://vocabulary.uncefact.org/untp/volumetric-accounting/0.1/",
    ],
    type: ["DigitalFacilityRecord", "VerifiableCredential"],
    id: `${origin}/dfr/${period ? period.from.slice(0, 10) : "current"}`,
    issuer: { type: ["Party"], id: node.register, name: p.name },
    validFrom: p.issuedAt,
    name: `Digital Facility Record — ${p.name}`,
    credentialSubject: {
      type: ["Facility"],
      id: node.register,
      name: p.name,
      ...(p.description ? { description: p.description } : {}),
      ...(p.country ? {
        countryOfOperation: { countryCode: p.country.code, countryName: p.country.name },
      } : {}),
      processCategory: p.types.map((name) => ({ type: ["Classification"], name })),
      address: { addressLocality: p.location },
      relatedDocument: p.conformity.map((name) => ({ linkName: name, linkType: "dcc" })),
      ...(p.disclosedSuppliers?.length ? {
        relatedParty: p.disclosedSuppliers.map((id) => ({ role: "supplier", party: { id } })),
      } : {}),

      // The declared method. Without it every figure below is uninterpretable,
      // because the same arithmetic supports segregation and mass balance and
      // produces different labels from identical books.
      reportingBasis: {
        ...(period ? {
          balancingPeriod: { startDate: period.from.slice(0, 10), endDate: period.to.slice(0, 10) },
        } : {}),
        register: node.register,
        material: p.material,
        rules: [...reg.rules.values()].map((r) => ({
          attribute: r.attribute,
          kind: r.kind,
          direction: r.direction,
          custodyModel: r.custodyModel,
          allocationRule: r.apportionment,
          ...(r.referenceCriteria ? { allocationRuleReference: r.referenceCriteria } : {}),
          unit: r.unit,
        })),
        witness: open?.witnesses ?? [],
      },

      // The head at the close, not the current head, which moves.
      ...(head ? {
        registerHead: {
          root: head.root,
          treeSize: head.treeSize,
          timestamp: head.timestamp,
          proof: head.proof,
          ...(head.witnessProofs?.length ? { witnessProofs: head.witnessProofs } : {}),
          ...(p.supersedes ? { predecessor: { facilityRecord: p.supersedes } } : {}),
        },
      } : {}),

      // A total and what makes it checkable, which a bare figure is not.
      performanceClaim: sumRoots.map((e) => ({
        type: ["Claim"],
        referenceCriteria: [{ id: e.attribute[0] }],
        ...(period ? {
          applicablePeriod: {
            startDate: period.from.slice(0, 10), endDate: period.to.slice(0, 10),
          },
        } : {}),
        claimedPerformance: [{
          metric: { id: e.attribute[0] },
          value: e.sumRoot?.total ?? 0,
          unit: e.unit ?? "TNE",
        }],
        volumetricCommitment: {
          sumRoot: `${node.register}#${e.sequence}`,
          version: e.sumRoot?.version,
          root: e.sumRoot?.root,
          leafCount: e.sumRoot?.leafCount,
          mapping: e.sumRoot?.mapping,
          leafDigests: e.sumRoot?.leafDigests,
        },
      })),

      // What came in, split by how well evidenced it was. The weaker claim is
      // the credible one, and nothing else in the model lets a facility make it.
      ...(lists.length ? {
        inboundCommitment: lists.map((e) => ({
          listCommitment: `${node.register}#${e.sequence}`,
          ...(e.attribute[0] ? { attribute: e.attribute[0] } : {}),
          ...(period ? {
            applicablePeriod: {
              startDate: period.from.slice(0, 10), endDate: period.to.slice(0, 10),
            },
          } : {}),
          ...e.list,
        })),
      } : {}),
    },
  };
}
