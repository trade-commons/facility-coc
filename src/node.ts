/**
 * The facility node.
 *
 * Holds one register, persists it, and publishes the static surface the
 * discovery design specifies. Every refusal comes from the library rather than
 * from here: this class decides where bytes go, not what is allowed.
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { join } from "node:path";
import {
  Register, audit, auditInputFrom, countersign, generateKeyPair, issueReceipt,
  periodBundle, signHead, signerFor, staticResolver, toHex, fromHex, consistencyProof,
  type AttributeRule, type AuditReport, type Entry, type Head, type KeyPair,
  type PeriodBundle, type Receipt,
} from "volumetric-accounting";
import { read, statePath, write, type Persisted } from "./store.js";
import { issueFacilityRecord } from "./credentials.js";

/**
 * How a witness is asked: the statement, and a way to fetch the proof it needs.
 *
 * `seal` takes one or several. Several produce one head carrying one proof each,
 * which is what the declared witness set means.
 */
export type Countersigner = (
  statement: Head extends never ? never : ReturnType<Register["head"]>,
  proofFrom: (fromSize: number) => string[],
) => { verificationMethod: string; signature: string };

/**
 * What a facility says about itself in public: what it is, where, and what it
 * handles. Never who it trades with — that is the one thing the surface cannot
 * carry, and the viewer's graph has to live with it.
 */
export interface FacilityRecord {
  readonly name: string;
  readonly types: readonly string[];
  readonly location: string;
  readonly material: string;
  readonly conformity: readonly string[];
  /**
   * Suppliers this facility chooses to name in public.
   *
   * Almost nobody does, and the design never requires it: a supplier list is
   * the most commercially sensitive thing a facility holds. Brands under
   * consumer pressure are the exception and publish theirs, which is why the
   * disclosure runs downstream-first in practice. Empty is the normal case.
   */
  readonly disclosedSuppliers?: readonly string[];
}

export interface NodeOptions {
  readonly dir: string;
  readonly register: string;
  readonly now?: () => string;
  readonly random?: (n: number) => Uint8Array;
}

export class FacilityNode {
  readonly dir: string;
  readonly register: string;
  #reg: Register;
  #keys: KeyPair;
  #heads: Head[] = [];
  #passports: Record<string, unknown>[] = [];
  #retained: Record<string, unknown>[] = [];
  #attestations: Record<string, unknown>[] = [];
  #now: () => string;

  private constructor(opts: NodeOptions, keys: KeyPair) {
    this.dir = opts.dir;
    this.register = opts.register;
    this.#keys = keys;
    this.#now = opts.now ?? (() => new Date().toISOString());
    this.#reg = new Register({
      register: opts.register,
      signer: signerFor(keys),
      ...(opts.now ? { now: opts.now } : {}),
      ...(opts.random ? { random: opts.random } : {}),
    });
  }

  /** A new facility, with its own key. */
  static create(opts: NodeOptions): FacilityNode {
    const keys = generateKeyPair(`${opts.register}#log-signing`);
    const node = new FacilityNode(opts, keys);
    node.save();
    return node;
  }

  /** An existing one, from its own directory. */
  static open(opts: NodeOptions): FacilityNode {
    const state = read<Persisted>(statePath(opts.dir));
    if (!state) throw new Error(`no register at ${opts.dir}`);
    const keys: KeyPair = {
      verificationMethod: state.keys.verificationMethod,
      privateKey: createPrivateKey(state.keys.privateKeyPem),
      publicKey: createPublicKey(state.keys.publicKeyPem),
    };
    const node = new FacilityNode({ ...opts, register: state.register }, keys);
    node.#replay(state);
    return node;
  }

  get registerObject(): Register { return this.#reg; }
  get entries(): readonly Entry[] { return this.#reg.entries; }
  get heads(): readonly Head[] { return this.#heads; }

  /**
   * The passports this facility has issued.
   *
   * A facility holds its own, the way it holds its own book. They are public
   * in the sense that a buyer is handed one and a movement event points at the
   * batch it describes, so the published surface serves them.
   */
  get passports(): readonly Record<string, unknown>[] { return this.#passports; }

  rememberPassport(dpp: Record<string, unknown>): void {
    const id = dpp["id"];
    if (!this.#passports.some((d) => d["id"] === id)) this.#passports.push(dpp);
  }

  /**
   * The documents this facility was handed and kept.
   *
   * Distinct from `passports`, which this facility issued. An inbound entry
   * cites the event it arrived with by digest, and a digest says which document
   * was meant without bringing it back: an event is never published, so if the
   * holder does not keep it nobody can check the citation, including the holder.
   * Retention is what turns that digest from an assertion into a check.
   */
  get retained(): readonly Record<string, unknown>[] { return this.#retained; }

  retain(doc: Record<string, unknown>): void {
    const id = doc["id"];
    if (!this.#retained.some((d) => d["id"] === id)) this.#retained.push(doc);
  }

  /**
   * Attestations issued about this facility, which it publishes.
   *
   * Separate from `retained` because the two have opposite disclosure rules.
   * Retained documents are what a counterparty handed over, and an event names
   * who traded with whom, so publishing them would undo the whole design. An
   * attestation is about this facility and says nothing about its customers, so
   * it is published: an audit nobody can fetch persuades nobody.
   */
  get attestations(): readonly Record<string, unknown>[] { return this.#attestations; }

  attest(doc: Record<string, unknown>): void {
    const id = doc["id"];
    if (!this.#attestations.some((d) => d["id"] === id)) this.#attestations.push(doc);
  }
  get verificationMethod(): string { return this.#keys.verificationMethod; }
  get publicKey() { return this.#keys.publicKey; }

  /**
   * Replay the persisted entries through the register.
   *
   * Deliberately a replay rather than a restore: reloading a book runs it back
   * through the same operations and the same refusals, so a file edited by hand
   * fails to load rather than loading as a valid register.
   */
  #replay(state: Persisted): void {
    for (const e of state.entries) {
      const nonce = state.nonces[String(e.sequence)];
      const secret = state.secrets[String(e.sequence)];
      this.#reg.restore(e, nonce ? fromHex(nonce) : undefined,
                        secret ? fromHex(secret) : undefined);
    }
    this.#heads = state.heads as Head[];
    this.#passports = (state.passports ?? []) as Record<string, unknown>[];
    this.#retained = (state.retained ?? []) as Record<string, unknown>[];
    this.#attestations = (state.attestations ?? []) as Record<string, unknown>[];
  }

  save(): void {
    const nonces: Record<string, string> = {};
    const secrets: Record<string, string> = {};
    for (const e of this.#reg.entries) {
      const n = this.#reg.nonceOf(e.sequence);
      if (n) nonces[String(e.sequence)] = toHex(n);
      const s = this.#reg.secretOf(e.sequence);
      if (s) secrets[String(e.sequence)] = toHex(s);
    }
    const state: Persisted = {
      register: this.register,
      entries: this.#reg.entries,
      nonces, secrets,
      heads: this.#heads,
      passports: this.#passports,
      retained: this.#retained,
      attestations: this.#attestations,
      keys: {
        verificationMethod: this.#keys.verificationMethod,
        privateKeyPem: this.#keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        publicKeyPem: this.#keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
      },
    };
    write(statePath(this.dir), state);
  }

  /**
   * Sign the current head and keep it in the chain.
   *
   * A witness is handed the statement and a way to ask for the consistency
   * proof it needs, because only the witness knows which size it last signed.
   * The node serves that proof over sizes and roots, which is all a witness is
   * ever shown.
   */
  seal(countersignWith?: Countersigner | readonly Countersigner[]): Head {
    const s = this.#reg.head();
    let head = signHead(s, signerFor(this.#keys));
    // Every witness countersigns the one head, rather than each getting a head
    // of its own. `countersign` accumulates, so a caller that sealed once per
    // witness would leave no single head carrying the full set, and a holder
    // checking that the declared witnesses all signed could not do it from any
    // one of them.
    const witnesses = countersignWith === undefined
      ? []
      : Array.isArray(countersignWith) ? countersignWith : [countersignWith as Countersigner];
    if (witnesses.length > 0) {
      const leaves = this.#reg.leaves();
      const proofFrom = (from: number) => consistencyProof(leaves, from, s.treeSize).map(toHex);
      for (const w of witnesses) head = countersign(head, w(s, proofFrom));
    }
    this.#heads.push(head);
    this.save();
    return head;
  }

  /**
   * The latest head that covers an entry, sealing a new one if none does.
   *
   * A head signed before the entry existed cannot carry an inclusion proof for
   * it, and asking for one is a refusal rather than a smaller proof. Sealing
   * within a period is allowed, so the honest answer is to seal.
   */
  headCovering(sequence: number): Head {
    const latest = this.#heads[this.#heads.length - 1];
    return latest && latest.treeSize >= sequence ? latest : this.seal();
  }

  receiptFor(sequence: number): Receipt {
    return issueReceipt(this.#reg, sequence, this.headCovering(sequence));
  }

  bundle(): PeriodBundle {
    const head = this.#heads[this.#heads.length - 1] ?? this.seal();
    const allocations = this.#reg.entries
      .filter((e) => e.type === "allocation")
      .map((e) => e.sequence);
    return periodBundle(this.#reg, head, allocations, this.#now());
  }

  auditReport(resolveExtra: readonly KeyPair[] = []): AuditReport {
    // Everything this facility can produce: what it issued and what it was
    // handed and kept. Both halves are needed, because an allocation binds the
    // passport this facility issued and an inbound binds the documents it
    // received. An auditor gets the same check only if the engagement copy
    // carries them.
    return audit(
      auditInputFrom(this.#reg, this.#heads, [...this.#passports, ...this.#retained]),
      staticResolver([this.#keys, ...resolveExtra]));
  }

  // ------------------------------------------------------------- publication
  /**
   * The static surface, laid out as the discovery design specifies.
   *
   * Public entries only. A linkset says where to look and carries no weight of
   * its own, which is why nothing here is signed except the things that were
   * already signed when they were written.
   */
  publish(root: string, origin: string, record?: FacilityRecord): string[] {
    const written: string[] = [];
    const put = (rel: string, value: unknown) => {
      write(join(root, rel), value);
      written.push(rel);
    };

    put(".well-known/did.json", {
      id: this.register,
      verificationMethod: [{
        id: this.#keys.verificationMethod,
        type: "Ed25519VerificationKey2020",
        controller: this.register,
        publicKeyPem: this.#keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
      }],
      assertionMethod: [this.#keys.verificationMethod],
    });

    // What a facility is, and what its book came to over the period, as the
    // facility record the protocol already has. Nothing else on the surface
    // says whether this is a mine or a battery plant.
    if (record) {
      put("facility-record.json",
          issueFacilityRecord(this, { ...record, issuedAt: this.#now() }));
    }

    // The passports this facility issued, served at the path their product
    // IRIs resolve to, so a movement event's quantityList leads to the batch
    // it describes rather than to a dead reference.
    const passportPaths: string[] = [];
    for (const dpp of this.#passports) {
      const subject = dpp["credentialSubject"] as Record<string, unknown>;
      const path = String(subject["id"] ?? "").replace(/^https?:\/\/[^/]+\//, "");
      if (!path) continue;
      put(`${path}.json`, dpp);
      passportPaths.push(path);
    }

    // The audit, issued about this facility by somebody else. Published because
    // it is the only thing on the surface that an independent party signed, and
    // the one artefact that lets a reader tell an audited book from a book.
    const attestationPaths: string[] = [];
    for (const a of this.#attestations) {
      const slug = String(a["id"] ?? "").split("/").pop();
      if (!slug) continue;
      put(`attestations/${slug}.json`, a);
      attestationPaths.push(`attestations/${slug}.json`);
    }

    for (const h of this.#heads) put(`heads/${h.treeSize}.json`, h);
    const latest = this.#heads[this.#heads.length - 1];
    if (latest) put("heads/latest.json", latest);

    const publicEntries = this.#reg.entries.filter(
      (e) => e.type === "sum-root" || e.type === "list-commitment");
    for (const e of publicEntries) put(`entries/${e.sequence}.json`, e);

    put("linkset.json", {
      anchor: origin,
      links: [
        { rel: "volumetric-register", href: this.register },
        ...(record ? [{ rel: "facility-record", href: `${origin}/facility-record.json` }] : []),
        ...passportPaths.map((path) => ({
          rel: "product-passport", href: `${origin}/${path}.json`,
        })),
        { rel: "register-head", href: `${origin}/heads/latest.json` },
        ...attestationPaths.map((path) => ({
          rel: "audit-attestation", href: `${origin}/${path}`,
        })),
        ...publicEntries.map((e) => ({
          rel: e.type === "sum-root" ? "sum-root" : "list-commitment",
          href: `${origin}/entries/${e.sequence}.json`,
          ...(e.attribute[0] ? { attribute: e.attribute[0] } : {}),
        })),
      ],
    });
    return written;
  }
}
