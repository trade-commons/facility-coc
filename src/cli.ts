#!/usr/bin/env node
/**
 * The facility node, driven from a shell.
 *
 * Everything the sandbox does to a facility it does through this, so the whole
 * demonstration can run headlessly and in CI. A user interface that could do
 * something this cannot would be a user interface holding state.
 */
import { parseArgs } from "node:util";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import {
  Witness, signerFor, staticResolver, verifyReceipt, verifyBundle,
  type AttributeRule, type KeyPair, type Receipt, type WitnessState, type WitnessStore,
} from "volumetric-accounting";
import { FacilityNode } from "./node.js";
import {
  digestOf, issueEvent, issuePassport, nameOf, refTo, withVolumetricProof,
} from "./credentials.js";
import { read, write } from "./store.js";

const USAGE = `facility <command> [options]

  init <dir> --register <did>
  status <dir>
  open-period <dir> --attribute <id> [--kind mass-share|burden] [--direction benefit|burden]
                    [--custody mass-balance|segregated|controlled-blending]
                    [--apportionment elective|proportional|causal] [--unit TNE]
                    [--from <date>] [--to <date>] [--witness <did>]
  receive <dir> --quantity <n> [--attribute <id>] [--unit TNE] [--basis contained-dry]
                [--derived-from <entry>] [--shipment <id>]
  passport <dir> --batch <id> --product <name> --quantity <n> [--attribute <id>]
                 [--fraction <0..1>] [--unit TNE] [--basis contained-dry] --out <file>
  allocate <dir> --quantity <n> --to <did> [--attribute <id>] [--unit TNE]
                 [--basis contained-dry] [--shipment <id>]
                 [--passport <file>] [--fraction <0..1>]
  ship <dir> --quantity <n> --to <did> --passport <file> --shipment <id>
             [--attribute <id>] [--fraction <0..1>] --out <event.json>
  write-off <dir> --quantity <n> --reason <code> [--attribute <id>] [--unit TNE]
  expire <dir> --quantity <n> [--attribute <id>] [--unit TNE]
  seal <dir> [--witness-store <path>] [--witness-did <did>]
  close <dir>
  publish <dir> --out <path> --origin <url>
  receipt <dir> --entry <n> [--out <file>]
  bundle <dir> [--out <file>]
  verify <receipt-or-bundle.json> --did <did.json> [--witness-did-doc <did.json>]
  audit <dir>
  witness-init <key.json>
  witness-did <key.json> --did <id> [--out <did.json>]
`;

function fail(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function node(dir: string): FacilityNode {
  try {
    return FacilityNode.open({ dir, register: "" });
  } catch {
    return fail(`no register at ${dir}. Run: facility init ${dir} --register <did>`);
  }
}

const options = {
  register: { type: "string" }, attribute: { type: "string" }, kind: { type: "string" },
  direction: { type: "string" }, custody: { type: "string" }, apportionment: { type: "string" },
  unit: { type: "string" }, basis: { type: "string" }, from: { type: "string" },
  to: { type: "string" }, witness: { type: "string" }, quantity: { type: "string" },
  "derived-from": { type: "string" }, shipment: { type: "string" }, to_: { type: "string" },
  reason: { type: "string" }, out: { type: "string" }, origin: { type: "string" },
  entry: { type: "string" }, did: { type: "string" }, "witness-store": { type: "string" },
  "witness-did": { type: "string" }, "witness-did-doc": { type: "string" },
  batch: { type: "string" }, product: { type: "string" }, fraction: { type: "string" },
  passport: { type: "string" },
} as const;

function main(argv: string[]): void {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h") {
    process.stdout.write(USAGE);
    return;
  }
  const positional: string[] = [];
  const flags: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (a.startsWith("--")) { flags.push(a, rest[++i] ?? ""); } else positional.push(a);
  }
  // `--to` is a counterparty for allocate and a date for open-period.
  const { values } = parseArgs({ args: flags, options, strict: false });
  const v = values as Record<string, string | undefined>;
  const dir = positional[0] ?? fail("which directory?");
  const num = (s: string | undefined, what: string) => {
    const n = Number(s);
    if (!Number.isFinite(n)) fail(`${what} must be a number`);
    return n;
  };
  const attribute = v.attribute ? [v.attribute] : [];

  switch (command) {
    case "init": {
      if (!v.register) fail("init needs --register <did>");
      const n = FacilityNode.create({ dir, register: v.register });
      process.stdout.write(`${n.register}\ncreated in ${dir}\n`);
      return;
    }
    case "status": {
      const n = node(dir);
      const m = n.registerObject.material();
      process.stdout.write(
        `${n.register}\n` +
        `  entries   ${n.entries.length}\n` +
        `  heads     ${n.heads.length}\n` +
        `  material  in ${m.inbound}, lost ${m.lost}, allocated ${m.allocated}, held ${m.closing}\n` +
        [...n.registerObject.rules.keys()].map((a) => {
          const b = n.registerObject.attribute(a);
          return `  ${a}\n      in ${b.inbound}, lost ${b.lost}, allocated ${b.allocated}, held ${b.closing}\n`;
        }).join("") +
        `  findings  ${n.registerObject.findings().length}\n`);
      return;
    }
    case "open-period": {
      const n = node(dir);
      if (!v.attribute) fail("open-period needs --attribute <id>");
      const rule: AttributeRule = {
        attribute: v.attribute,
        kind: (v.kind ?? "mass-share") as AttributeRule["kind"],
        direction: (v.direction ?? "benefit") as AttributeRule["direction"],
        custodyModel: (v.custody ?? "mass-balance") as AttributeRule["custodyModel"],
        apportionment: (v.apportionment ?? "elective") as AttributeRule["apportionment"],
        unit: v.unit ?? "TNE",
      };
      const e = n.registerObject.openPeriod({
        rules: [rule],
        balancingPeriod: { from: v.from ?? "2026-01-01", to: v.to ?? "2026-03-31" },
        ...(v.witness ? { witnesses: [v.witness] } : {}),
      });
      n.save();
      process.stdout.write(`#${e.sequence} period-open ${rule.attribute}\n`);
      return;
    }
    case "receive": {
      const n = node(dir);
      const e = n.registerObject.receive({
        attribute, quantity: num(v.quantity, "--quantity"), unit: v.unit ?? "TNE",
        ...(v.basis ? { massBasis: v.basis } : {}),
        ...(v["derived-from"] ? { derivedFrom: v["derived-from"] } : {}),
        ...(v.shipment ? { shipmentId: v.shipment } : {}),
      });
      n.save();
      process.stdout.write(`#${e.sequence} inbound ${e.quantity} ${e.unit}\n`);
      return;
    }
    case "passport": {
      const n = node(dir);
      if (!v.batch || !v.out) fail("passport needs --batch <id> and --out <file>");
      const doc = issuePassport(n, {
        batch: v.batch,
        product: v.product ?? "unnamed product",
        ...(v.basis ? { massBasis: v.basis } : {}),
        issuedAt: new Date().toISOString(),
        claims: v.attribute
          ? [{ attribute: v.attribute, massFraction: v.fraction ? num(v.fraction, "--fraction") : 1 }]
          : [],
      });
      write(v.out, doc);
      process.stdout.write(`${v.out}\n${digestOf(doc)}\n`);
      return;
    }
    case "allocate": {
      const n = node(dir);
      if (!v.to) fail("allocate needs --to <did>");
      const passport = v.passport
        ? refTo(JSON.parse(readFileSync(v.passport, "utf8")))
        : undefined;
      if (attribute.length && !passport) {
        fail("allocating a claim needs --passport <file>: a quality is a statement about a " +
             "product, not about this entry");
      }
      const volume = num(v.quantity, "--quantity");
      const split = v.fraction !== undefined && passport
        ? n.registerObject.allocateDerived({
            attribute: attribute[0]!, volume, fraction: num(v.fraction, "--fraction"),
            unit: v.unit ?? "TNE", counterparty: v.to, passport,
            ...(v.basis ? { massBasis: v.basis } : {}),
            ...(v.shipment ? { shipmentId: v.shipment } : {}),
          })
        : { claim: n.registerObject.allocate({
            attribute, quantity: volume, unit: v.unit ?? "TNE",
            counterparty: v.to, ...(v.basis ? { massBasis: v.basis } : {}),
            ...(v.shipment ? { shipmentId: v.shipment } : {}),
            ...(passport ? { passport } : {}),
          }) };
      n.save();
      const e = split.claim;
      process.stdout.write(`#${e.sequence} allocation ${e.quantity} ${e.unit} to ${v.to}` +
        (v.fraction !== undefined ? ` (${v.fraction} of ${volume}, from the passport)` : "") + "\n");
      if ("remainder" in split && split.remainder) {
        const r = split.remainder;
        process.stdout.write(
          `#${r.sequence} allocation ${r.quantity} ${r.unit} to ${v.to} (the unclaimed rest of the volume)\n`);
      }
      return;
    }
    case "ship": {
      const n = node(dir);
      if (!v.to || !v.passport || !v.shipment || !v.out) {
        fail("ship needs --to, --passport, --shipment and --out");
      }
      const doc = JSON.parse(readFileSync(v.passport, "utf8"));
      const passport = refTo(doc);
      const subject = doc.credentialSubject ?? {};
      const volume = num(v.quantity, "--quantity");
      const event = issueEvent(n, {
        shipmentId: v.shipment, quantity: volume, unit: v.unit ?? "TNE",
        passport, product: String(subject.name ?? "product"),
        batch: String(subject.batchNumber ?? v.batch ?? "batch"),
        destination: v.to, occurredAt: new Date().toISOString(),
      }) as unknown as Record<string, unknown>;
      const split = attribute.length
        ? n.registerObject.allocateDerived({
            attribute: attribute[0]!, volume,
            fraction: v.fraction ? num(v.fraction, "--fraction") : 1,
            unit: v.unit ?? "TNE", counterparty: v.to, shipmentId: v.shipment,
            passport, event: nameOf(event as unknown as { id: string }),
            ...(v.basis ? { massBasis: v.basis } : {}),
          })
        : { claim: n.registerObject.allocate({
            attribute: [], quantity: volume, unit: v.unit ?? "TNE",
            counterparty: v.to, shipmentId: v.shipment,
          }) };
      n.save();
      const e = split.claim;
      write(v.out, withVolumetricProof(event, n, e.sequence, n.headCovering(e.sequence)));
      process.stdout.write(`#${e.sequence} allocation ${e.quantity} ${e.unit} to ${v.to}` +
        ("remainder" in split && split.remainder
          ? `, and #${split.remainder.sequence} for the unclaimed ${split.remainder.quantity}`
          : "") + `\n${v.out}\n`);
      return;
    }
    case "write-off": {
      const n = node(dir);
      const e = n.registerObject.writeOff({
        attribute, quantity: num(v.quantity, "--quantity"), unit: v.unit ?? "TNE",
        reason: (v.reason ?? "process-loss") as "process-loss",
      });
      n.save();
      process.stdout.write(`#${e.sequence} loss ${e.quantity} ${e.unit} (${e.reason})\n`);
      return;
    }
    case "expire": {
      const n = node(dir);
      const e = n.registerObject.expire({
        attribute, quantity: num(v.quantity, "--quantity"), unit: v.unit ?? "TNE",
      });
      n.save();
      process.stdout.write(`#${e.sequence} expiry ${e.quantity} ${e.unit}\n`);
      return;
    }
    case "seal": {
      const n = node(dir);
      const storePath = v["witness-store"];
      let head;
      if (storePath && v["witness-did"]) {
        const w = witnessFrom(storePath, v["witness-did"]);
        head = n.seal((s, proofFrom) => w.countersign(s, proofFrom));
      } else {
        head = n.seal();
      }
      process.stdout.write(`head ${head.root.slice(0, 16)} at ${head.treeSize} entries` +
        `${head.witnessProofs.length ? `, ${head.witnessProofs.length} witness` : ""}\n`);
      return;
    }
    case "witness-init": {
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      write(dir, {
        publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
        privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      });
      process.stdout.write(`${dir}\n`);
      return;
    }
    case "witness-did": {
      const keys = read<{ publicKeyPem: string }>(dir);
      if (!keys) fail(`no witness key at ${dir}`);
      if (!v.did) fail("witness-did needs --did <id>");
      write(v.out ?? "witness-did.json", {
        id: v.did.split("#")[0],
        verificationMethod: [{ id: v.did, type: "Ed25519VerificationKey2020",
                               controller: v.did.split("#")[0], publicKeyPem: keys.publicKeyPem }],
      });
      process.stdout.write(`${v.out ?? "witness-did.json"}\n`);
      return;
    }
    case "close": {
      const n = node(dir);
      const { sumRoots, listCommitments } = n.registerObject.closePeriod();
      n.save();
      for (const sr of sumRoots) {
        process.stdout.write(`#${sr.sequence} sum-root ${sr.attribute[0]} total ${sr.sumRoot!.total} ` +
          `over ${sr.sumRoot!.leafCount} leaves\n`);
      }
      for (const lc of listCommitments) {
        process.stdout.write(`#${lc.sequence} list-commitment ` +
          `${lc.attribute[0] ?? "unattributed"} ` +
          `${lc.list!.quantity ?? "?"} ${lc.list!.unit ?? ""} over ` +
          `${lc.list!.leafCount} deliveries, ` +
          `${lc.list!.evidenceProfile.typedIn} typed in\n`);
      }
      return;
    }
    case "publish": {
      const n = node(dir);
      if (!v.out || !v.origin) fail("publish needs --out <path> --origin <url>");
      const files = n.publish(v.out, v.origin);
      process.stdout.write(files.map((f) => `${v.out}/${f}`).join("\n") + "\n");
      return;
    }
    case "receipt": {
      const n = node(dir);
      const r = n.receiptFor(num(v.entry, "--entry"));
      if (v.out) { write(v.out, r); process.stdout.write(`${v.out}\n`); }
      else process.stdout.write(JSON.stringify(r, null, 2) + "\n");
      return;
    }
    case "bundle": {
      const n = node(dir);
      const b = n.bundle();
      if (v.out) { write(v.out, b); process.stdout.write(`${v.out}\n`); }
      else process.stdout.write(JSON.stringify(b, null, 2) + "\n");
      return;
    }
    case "verify": {
      if (!v.did) fail("verify needs --did <did.json>");
      const doc = JSON.parse(readFileSync(v.did, "utf8"));
      const pairs: KeyPair[] = keysFrom(doc);
      if (v["witness-did-doc"]) {
        pairs.push(...keysFrom(JSON.parse(readFileSync(v["witness-did-doc"], "utf8"))));
      }
      const subject = JSON.parse(readFileSync(dir, "utf8"));
      const resolve = staticResolver(pairs);
      if (Array.isArray(subject.receipts)) {
        const c = verifyBundle(subject, resolve);
        report(`bundle of ${subject.receipts.length}`, c.ok, [
          ["head signed", c.head.signedByRegister],
          ["heads connect", c.connected],
          ["every receipt", c.receipts.every((r) => r.ok)],
        ]);
        process.exit(c.ok ? 0 : 1);
      }
      const c = verifyReceipt(subject as Receipt, resolve);
      report(`${subject.register}#${subject.entry.sequence}`, c.ok, [
        ["leaf rebuilds", c.leafRebuilds],
        ["folds to head", c.foldsToHead],
        ["head signed", c.head.signedByRegister],
        ["witnesses", c.head.invalidWitnesses.length === 0],
        ...c.sums.map((s) => [`${s.attribute} totals ${s.total}`,
                              s.foldsToSumRoot && s.ownDigestMatches !== false] as [string, boolean]),
      ]);
      process.exit(c.ok ? 0 : 1);
    }
    case "audit": {
      const n = node(dir);
      const r = n.auditReport();
      process.stdout.write(`${r.register}: ${r.entryCount} entries, ${r.checksRun.length} checks\n`);
      for (const f of r.findings) {
        process.stdout.write(`  ${f.invariant}${f.entry ? ` ${f.entry}` : ""}: ${f.detail}\n`);
      }
      process.stdout.write(r.ok ? "  clean\n" : `  ${r.findings.length} finding(s)\n`);
      process.exit(r.ok ? 0 : 1);
    }
    default:
      fail(`unknown command ${command}\n\n${USAGE}`);
  }
}

function keysFrom(doc: { verificationMethod?: { id: string; publicKeyPem: string }[] }): KeyPair[] {
  return (doc.verificationMethod ?? []).map((m) => {
    const publicKey = createPublicKey(m.publicKeyPem);
    return { verificationMethod: m.id, publicKey, privateKey: publicKey } as unknown as KeyPair;
  });
}

/**
 * A witness kept in a file, so separate shells share one.
 *
 * Writing through on every set is the whole point: the state is the service,
 * and a witness that loses it has become a witness that signs anything.
 */
class FileStore implements WitnessStore {
  #state: Record<string, WitnessState>;
  constructor(private readonly path: string) {
    this.#state = read<Record<string, WitnessState>>(path) ?? {};
  }
  get(register: string): WitnessState | undefined { return this.#state[register]; }
  set(register: string, state: WitnessState): void {
    this.#state[register] = state;
    write(this.path, this.#state);
  }
}

function witnessFrom(statePath: string, did: string): Witness {
  const keyPath = join(statePath, "..", "witness-key.json");
  const keys = read<{ publicKeyPem: string; privateKeyPem: string }>(keyPath);
  if (!keys) {
    fail(`no witness key at ${keyPath}. Create one with: facility witness-init ${keyPath}`);
  }
  const pair: KeyPair = {
    verificationMethod: did,
    publicKey: createPublicKey(keys.publicKeyPem),
    privateKey: createPrivateKey(keys.privateKeyPem),
  };
  return new Witness(signerFor(pair), new FileStore(statePath));
}

function report(subject: string, ok: boolean, lines: [string, boolean][]): void {
  process.stdout.write(`${subject}\n`);
  for (const [what, good] of lines) {
    process.stdout.write(`  ${good ? "ok  " : "FAIL"}  ${what}\n`);
  }
  process.stdout.write(ok ? "  verified\n" : "  did not verify\n");
}

main(process.argv.slice(2));
