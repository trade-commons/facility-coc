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
