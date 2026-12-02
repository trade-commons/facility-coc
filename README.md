# facility-coc

A facility node: one register on disk, the operations that write to it, and the static surface it
publishes.

An application, not a library. It decides where bytes go; it decides nothing about what is allowed.
Every refusal comes from `volumetric-accounting`, which is the point — a demonstration where the
node enforced its own rules would be demonstrating the node.

```bash
pnpm install
pnpm test
```

The dependency on `volumetric-accounting` is a local link, so the two are expected side by side:

```bash
git clone https://github.com/trade-commons/volumetric-accounting.git
git clone https://github.com/trade-commons/facility-coc.git
cd volumetric-accounting && pnpm install && pnpm build
cd ../facility-coc && pnpm install && pnpm test
```

## What a facility writes to, and what it publishes

One directory per facility, and a facility reads and writes nothing else. That is what makes loose
coupling a property of the layout rather than a promise.

`state.json` is private and holds the entries, the nonces and per-leaf secrets beside them, the head
chain and the register's key. The published surface is separate and carries only what is public by
rule:

```
.well-known/did.json      the register's key, so anybody can check a head
facility.json             what this facility is: role, location, material, credentials
heads/<size>.json         every head ever published
heads/latest.json
entries/<n>.json          sum roots and list commitments, and nothing else
linkset.json              where to look, carrying no weight of its own
```

`facility.json` is a Digital Facility Record in all but name, and it exists because nothing else on
the surface says whether a register belongs to a mine or a battery plant. It carries one optional
field a facility will almost never use: `disclosedSuppliers`, for a facility that chooses to name
who it buys from. The design never requires it and never puts an identity there by itself. Brands
under consumer pressure publish their smelter lists; nobody upstream publishes anything.

A test asserts that no counterparty identifier appears anywhere in what is published, because that is
the claim the whole design makes and it is cheap to check.

## What a facility emits

`credentials.ts` issues the three documents the protocol already has, and no fourth one.

A **passport** says what is claimed of a product, at batch granularity, and states no quantity at
all. Batch and not model, deliberately: under mass balance the fraction is a fact about this batch
drawn from this pool, and binding the digest of a model-level document pins nothing about a
consignment.

Qualities only is a rule rather than an omission. A passport that also stated the batch tonnage
would let a reader compute the attributed figure from the passport alone, and a batch is not a
consignment: the claim covers a share of the batch, and how much of it moved is the event's
business. What does travel with the fraction is the basis it is stated on, since two thirds by gross
weight and two thirds by contained dry metal are different claims.

An **event** says how much moved, between whom, of which batch. It is an EPCIS object event with a
`shipping` business step, the volume in `quantityList` against the batch identifier the passport is
about, and the despatch advice in `bizTransactionList` carrying the high-entropy value both sides
quote. It carries no attributed figure, because that is the product of the passport's fraction and
the event's volume and belongs to neither.

A **facility record** says what the facility is and what its book came to over the period. Everything
volumetric in it is derived from the register rather than passed in, which is what makes it a
statement about the book rather than a second copy of it: the declared method and witness set, the
period's closing head, the commitment behind each published total, and the inbound commitment with
its evidence profile. A reader who ignores all four still has an ordinary facility record.

There is no receipt credential. The proof rides on the event as an extension, and it carries only
what exists at the moment of movement: the entry, its nonce, the inclusion proof and the signed
head. The sum path, the published total and the per-leaf secret arrive in the period bundle instead.
The secret in particular stays off the event, because an event gets forwarded to brokers and customs
whatever anyone intends, and that secret opens every future digest row.

`ship` does the whole thing in one command: issues the event, derives the attributed figure from the
passport, writes the entry with both documents bound by digest, and attaches the proof.

Where the batch is a blend it writes two entries, because the volume that left the gate is the volume
whatever share of it carries a claim. The claimed part draws on certified stock and the rest on
uncertified, and shipping a blend the facility cannot physically cover is refused rather than
recorded as the affordable half of it.

The substitution this is all arranged around is covered by a test. Reissue a passport at the same
address with a different fraction and it has a different digest, so the entry that bound the first
one reports both faults: that it is not the document relied on, and that the figure no longer
follows.

## Reloading is a replay

`FacilityNode.open` runs the persisted entries back through the same operations and the same
refusals they faced when they were written, rather than restoring a snapshot. A book edited after
being sealed no longer folds to the head it was sealed under, and the audit says so.

## Witnessing

`seal` hands a witness the head statement and a way to ask for the consistency proof it needs,
because only the witness knows which size it last signed. The node serves that proof over sizes and
roots, which is all a witness is ever shown.

The tests run one witness across several facilities, which is the real deployment shape: an
aggregator countersigns many registers and keeps one line of state per register. The first version of
the test harness gave every facility the same identity, and the witness refused the second book as
equivocation — correctly, since two different books under one identity is exactly what it exists to
prevent.
