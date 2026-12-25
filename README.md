# Watchtower

**A zero-dependency agent harness in pure C11.**

An agent is only as capable as its harness: the machinery that gives it
tools, work, memory, a schedule, and limits. Watchtower is that
machinery, written from scratch in a single C file with no external
dependencies — no runtime, no package manager, no interpreter. If a
machine has a C compiler, Watchtower builds there, for anyone.

```sh
cc -std=c11 -o watchtower watchtower.c   # or: make
```

## Why C11

- **One compiler, every platform.** C11 + POSIX is the most portable
  contract in computing. The same file builds on a workstation, a
  server, a router, a single-board computer in a repair bench.
- **No supply chain.** Zero dependencies means zero dependency risk:
  nothing to install, pin, audit, or watch break upstream.
- **You can read all of it.** The whole harness is one file. There is
  nowhere for behavior to hide.

## The gate doctrine

Watchtower's reason to exist is that autonomy without a gate is just
unsupervised execution. So the human-approval gate is **architecture,
not a setting**:

- A tool descriptor can declare `gated=yes`, and any task can carry
  `"gate":"human"`. Either one gates the task.
- A gated task **cannot execute** until an approval artifact exists at
  `approvals/<task-id>.ok`. There is no flag, environment variable, or
  config line that bypasses this — the check is a file-existence test
  on the only code path that dispatches work.
- Blocked tasks park in `pending/`, visible with `watchtower pending`.
  A human runs `watchtower approve <id>`; the next `run` executes.
- Every transition — enqueue, dispatch, gate-block, approve, complete,
  fail — is written to an **append-only audit log**. The queue is
  append-only too. History is never rewritten; corrections are new
  entries.

## Architecture

```
            jobs.d/*.job ──tick──▶ queue.jsonl ──run──▶ tools.d/*.tool
                                        │                    │
                                        │ gate:human           ▼
                                        ▼              results/<id>.{json,out,err}
                                   pending/ ──approve──▶ approvals/<id>.ok
            every event ──────────────────────────────▶ audit.log
```

| Piece | What it does |
|---|---|
| **Tool registry** | Tools are external programs described in `tools.d/`. The harness never hard-codes a capability; if a program can read stdin and write stdout, it can be a tool. |
| **Task queue** | `queue.jsonl`, append-only. One JSON object per line: id, tool, gate, due time, payload. |
| **Runner** | `watchtower run` drains due tasks, enforces the gate, captures stdout/stderr/exit code per task into `results/`. |
| **Scheduler** | `jobs.d/` entries fire every N minutes or daily at HH:MM. `watchtower tick` enqueues what is due; last-run stamps in `state/` survive restarts. Drive `tick` from cron/systemd for a self-running system. |
| **Human gate** | `pending/` + `approvals/`, as above. |
| **Audit log** | `audit.log`, append-only, timestamped. |
| **Doctor** | `watchtower doctor` self-checks the home layout, descriptors, and writability, and prints a PASS/FAIL report. |

## Layout of a Watchtower home

`$WATCHTOWER_HOME` (default: current directory):

```
queue.jsonl  audit.log
tools.d/   jobs.d/   pending/   approvals/   results/   state/
```

## Tool protocol

A tool is any program. Its descriptor `tools.d/<name>.tool`:

```
name=echo
description=Echo the request JSON back on stdout.
command=cat
gated=no
```

`command` runs under `/bin/sh -c`. The harness writes a request
document to the tool's **stdin**:

```json
{"id":"t1766620800_000001","tool":"echo","payload":"hello"}
```

The tool answers on **stdout** (captured verbatim to
`results/<id>.out`), may complain on **stderr** (`results/<id>.err`),
and its **exit code** decides `complete` (0) vs `fail` (anything else)
in `results/<id>.json`. That is the whole protocol: any language, any
program, one contract.

Schedule entries `jobs.d/<name>.job`:

```
tool=echo
payload=scheduled hello
every=5          # minutes — or: daily=04:30
gate=none        # or: human
```

## Commands

```
watchtower init                          create the home layout
watchtower doctor                        self-check report
watchtower tools                         list registered tools
watchtower enqueue <tool> [payload] [--gate human]
watchtower run                           drain due tasks (gate enforced)
watchtower tick                          enqueue due scheduled jobs
watchtower pending                       list gate-blocked tasks
watchtower approve <task-id>             write an approval artifact
```

## Honest scope of v0.1

Working today: registry, queue, runner, scheduler, gate, audit,
doctor, and an end-to-end test (`make test`) that proves the gate
blocks, approval releases, and the audit log records the full sequence
in order.

Not yet built (the roadmap, in order):

1. **Channels** — task intake/results over chat, mail, and local
   sockets, so a human can approve from anywhere.
2. **Worker spawning** — the harness launching and supervising AI
   worker processes against the queue, with per-worker tool scoping.
3. **MCP bridge** — exposing `tools.d/` to MCP-speaking agents and
   importing MCP servers as Watchtower tools.
4. **Memory index** — a searchable, hash-chained store of results and
   documents the harness can hand to workers as context.
5. **Retries and dead-letter handling** for failed tasks.
6. **Signed approvals** — approval artifacts carrying a human's
   cryptographic signature, not just a file.

## License

MIT — copyright James Marcus Anderson. Watchtower is stewarded under
the BareBoard White Hat Oath: legitimate repair, service, safety, and
research use.
