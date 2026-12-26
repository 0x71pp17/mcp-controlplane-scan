# mcp-controlplane-scan

![Go](https://img.shields.io/badge/Go-1.23-00ADD8?logo=go&logoColor=white)
![CI](https://github.com/0x71pp17/mcp-controlplane-scan/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue)

> Authorized use only. `cpscan` sends real requests, including state-changing
> ones. Run it only against a control plane you own or are authorized to test.
> The tool refuses non-loopback targets, but that is a guard rail, not permission.

A scanner for the HTTP control plane that local AI tools and MCP servers expose
on the loopback interface, and a hardened reference server that passes it.

## Why a loopback control plane needs defending

A tool that binds `127.0.0.1` and serves a browser UI is reachable from any page
the user has open. The source address stays `127.0.0.1` because it is the user's
own browser making the request, so checking the source is not enough. Four
controls close the gaps, and they are independent:

1. Loopback only, so the network cannot reach it.
2. A Host check on every request, reads included, which closes DNS rebinding.
3. An Origin check on state changes, matched on scheme, host, and port, which
   closes cross-site requests, including those from a page on another loopback port.
4. A per-session token, regenerated each start and never persisted, which covers
   requests where the browser sends no Origin, and which is also required on any
   read that returns secrets.

## Checks

| id | severity | what it observes |
|---|---|---|
| `host-rebind` | high | a foreign Host header is accepted on a read |
| `state-changing-get` | high | a state-changing route answers a GET |
| `unauthenticated-mutation` | high | a state change is accepted with no Origin or token |
| `unauthenticated-secret-read` | high | secret-shaped content is readable without a token |

## Run

```bash
go run ./cmd/cpscan -target http://127.0.0.1:7070 \
  -read-path / -mutate-path /api/execute -secret-path /api/config

# machine-readable output for a pipeline
go run ./cmd/cpscan -target http://127.0.0.1:7070 -format json
```

Exit codes:

| code | meaning |
|---|---|
| 0 | every check observed its control, and none reported a high-severity finding |
| 1 | a high-severity finding is present |
| 2 | usage error |
| 3 | the target is unreachable, and no checks were run |
| 4 | no high-severity finding, but one or more checks were inconclusive |

## Inconclusive checks

A check reports a finding, reports that its control held, or reports that it
could not tell. The third outcome is listed as inconclusive with the reason, and
it is never counted as a pass. A check is inconclusive when:

- its request did not complete (timeout, dropped connection);
- its route returned 404, so the control was never exercised;
- its route returned a 5xx, so the server failed before deciding;
- the read path fails under the target's own Host, so a rejected foreign Host
  cannot be attributed to a Host check (`host-rebind`);
- the mutation route rejected the probe body with 400, 415, or 422, which shows
  nothing about whether it would have rejected the caller (`unauthenticated-mutation`).

Point `-read-path`, `-mutate-path`, and `-secret-path` at routes the target
serves until no check is inconclusive.

The scanner refuses any target that is not a loopback address. It probes local
control planes and does not scan remote hosts.

## Example output

Against an unhardened control plane, JSON mode emits a self-describing envelope:

```json
{
  "target": "http://127.0.0.1:7070",
  "scanned_at": "2026-09-22T00:00:00Z",
  "findings": [
    {
      "check": "host-rebind",
      "severity": "high",
      "title": "Foreign Host header accepted on a read",
      "evidence": "GET / with Host: panel.attacker.example returned 200 OK",
      "remediation": "Reject any request whose Host is not the loopback authority the server binds, on reads as well as writes."
    }
  ],
  "inconclusive": [],
  "summary": { "high": 4, "medium": 0, "low": 0, "info": 0 }
}
```

`inconclusive` holds one `{ "check", "reason" }` entry per check that could not
observe its control. Text mode prints each finding, then each inconclusive
check, then a one-line summary:

```
summary: 0 high, 0 medium, 0 low, 0 info, 0 of 4 checks inconclusive
```

## Scope and boundaries

In scope: detection of four control-plane failure classes (foreign Host on a
read, state-changing GET, unauthenticated mutation, unauthenticated secret read)
against an http loopback target, plus a hardened reference server that passes
them.

Out of scope, by design:

- Remote hosts. The tool probes loopback control planes only and refuses any other target.
- Deep or authenticated scanning. It sends one or two requests per check, not a crawl.
- Non-HTTP control planes and application business-logic issues.
- Certainty on the secret-read check, which is a heuristic: a match is a finding, a clean read is reported as info for manual confirmation.

Authorized use only: the probes send real requests, including state-changing
ones. Run it only against a control plane you own or are authorized to test.

## Prior art

The checks encode the localhost control-plane threat model: a loopback HTTP
surface is reachable from any page in the user's browser, so source-address
checks are insufficient and DNS rebinding, cross-site requests, and
unauthenticated reads are the failure classes. The four defenses in the
reference server are the standard mitigations for that model.

## Reference server

`internal/reference` implements the four controls. The contract test in
`internal/probe/probe_test.go` runs the scanner against it and asserts no high
or medium findings and no inconclusive checks, and runs the scanner against an
open server and asserts every check fires, so the scanner and the reference
validate each other.

```bash
go test ./...
```
