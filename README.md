# Home-lab monitoring agent (public edition)

One-page overview: https://infra-and-agents.github.io/homelab-monitor/

## What it is

A monitoring agent for my own servers. The private version runs every 15 minutes on my home storage server. It watches storage, two rack servers, five UPS units, apps and backups, and tells me only when something needs me. It is at version 2.38 after more than 9,600 runs.

This repository is a trimmed copy of it: the same engine, with the checks for storage, UPS units and server hardware. The copy itself has only been run in its offline tests.

## How it works

1. Collect: read the state of pools, disks, UPS units and server hardware.
2. Compare: store it in SQLite and record an event only when a value changes.
3. Rate: rules in code rate everything a rule can rate.
4. Explain: a local model on my own GPU explains only what changed and no rule could rate. Nothing goes to a cloud model.
5. Alert: urgent findings go to my phone. The same alert is not sent again for 12 hours.
6. Re-check: a second, larger model reads the most serious urgent alert of a run again, if a model rated it. It can raise the rating, not lower it.

## What keeps it safe

- Where a wrong step could cost data (a pool that is down, a member out while another disk is failing, no margin left), the advice text is fixed, not written by a model.
- The facts set a lowest rating. A model cannot rate a degraded pool below urgent, unless a rebuild is already running.
- If the model is missing, the rules still rate and send what they can. The rest waits.
- The agent changes no settings on the systems it watches. It reads them, asks the local model server and sends alerts.
- The deploy script stops unless the build is the tested one and the live version is the expected one. Rollback is one script.

## How it was built and tested

It was built with an AI coding agent under my direction: I set the requirements, the agent writes most of the code, and I review the results and approve every deploy.

Every release is replayed offline against recorded events before it ships, and has its own rollback script. A second round puts small bugs into the code on purpose and checks that the tests catch them. For version 2.38 that was 49 of 49 checks passed and 22 of 22 seeded bugs caught.

## What this edition leaves out

- Checks that belong to my house, and the apps, backups and other machines.
- All real names, addresses, logins and history. Everything in `tests/` and `samples/` is made up.
- The model's instruction text, and the build program that makes each new version from the one before. The scripts in `ops/` are generic versions of the real ones.

## Known limits

- A read that fails (the storage API, or a disk that is asleep) can be recorded as an item gone and, on the next good run, as back.
- When one pool member is out and nothing else is failing, the advice comes from the model. The fixed texts cover the cases where a wrong step could cost data.
- After a long time without the model, only part of the backlog is explained when it returns. The events themselves stay in the history.
- A UPS alert that clears and comes back is sent again. The 12-hour window covers alerts that stand.

## Run the tests

Python 3 on Linux, standard library only, no network:

```
python3 tests/test_replay.py
python3 tests/test_seeded_bugs.py
python3 tests/make_samples.py
```

The first runs whole cycles of `agent/monitor.py` against a made-up lab. The second does the same with copies that have one bug each. The third writes `samples/` again.
