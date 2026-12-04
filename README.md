# The Perth Agreement — public record timestamps

Each week, the already-public record is fingerprinted and timestamped. Anyone can check that those files have not been quietly changed since.

This lives on the `public-record-ots` branch of the public repository [`kjwear1966-gif/the-perth-agreement`](https://github.com/kjwear1966-gif/the-perth-agreement/tree/public-record-ots). The default branch (`main`) holds only the scheduled workflow files, so the Monday stamp can run without weekly commits to the website files on `main`.

## Why a GitHub Action, not a Vercel cron

The archive should live in a public git repository, so a check does not depend on our website being up, and so a week is never rewritten in place. A scheduled GitHub Action on this repository:

- runs on Monday morning, Australia/Perth, with nobody touching it
- later upgrades the proof once Bitcoin has confirmed it
- is independent of Vercel and of the live site (the site and this repo were disconnected on purpose after an auto-deploy incident)
- never turns on `CIRCLES_OTS` (that flag is a different, still-off system for private dated records)

A Vercel cron would tie the record to our website and would not, by itself, keep a permanent public git archive.

## What is stamped

Only content that is already public: published letters, official statements already on the site, the published rules, invitation counts, the public practice Top 5 and shared ideas, the append-only corrections log, and (in the first snapshot) the adopted founding principles.

Private emails, private names, private conversations, individual votes, secrets and IP addresses are not included. A privacy and secrets scan must pass before a root is stamped. Only a 32-byte fingerprint of the weekly root is sent to the OpenTimestamps calendars.

## How a week is built

1. `python3 tools/snapshot.py collect --label weekly`
2. `python3 tools/snapshot.py scan` (must pass)
3. `python3 tools/snapshot.py stamp` (or `all` to do all three)
4. Later: `python3 tools/upgrade.py archive`

Each item has its own SHA-256. The items are joined with a Merkle tree (`tpa-merkle/1`, documented in `tools/merkle.py`). One weekly root is timestamped. The manifest lists every item’s hash and its Merkle path, so if one item is later taken down, the others can still be checked.

Corrections are append-only. An older snapshot is never edited.

## How to check

```
python3 tools/verify.py archive/2026-12-04
ots verify archive/2026-12-04/merkle-root.sha256.ots
sha256sum archive/2026-12-04/items/letters/ol-nations.txt
```

See also the How to check page (draft, not on the live site).

## First snapshot (genesis), 4 December 2026, Australia/Perth

- 17 items
- Merkle root: `6c507ec22a30c725d00835efedc1730a3702cd1f404f97490fbbd5c42568fe94`
- OpenTimestamps submission: accepted by the public calendars; pending Bitcoin confirmation at the time of the first stamp (08:11 AWST)

The 2 December prototype stamp was later confirmed in Bitcoin blocks 978433, 978436, 978439 and 978451.
