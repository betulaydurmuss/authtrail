# Architecture

```mermaid
flowchart LR
  L[auth.log / secure / journal] --> P[parse]
  T[tail: poll, rotation, truncation] --> P
  P --> S[store]
  S --> D[detect: bursts and rules]
  D --> S
  S --> R[report: summary, heatmap, links]
  R --> CLI[scan: table / json / markdown]
  S --> H[server: JSON API + SSE]
  H --> UI[embedded panel]
  G[demo generator, RFC 5737] --> S
```

## Packages

| Package | Role |
|---|---|
| `internal/parse` | Classic syslog and ISO timestamps, sshd and sudo messages into typed events. Infers the year for classic stamps and rolls it from December to January. |
| `internal/attack` | The ATT&CK techniques the rules map to, with tactic order for the matrix. |
| `internal/detect` | Splits events into gap-based bursts per source and per account and runs ten rules. Findings get a stable id from rule, source, accounts and first timestamp. |
| `internal/report` | Aggregates events and findings into a summary (heatmap, timeline, sources, accounts, source-account links, technique hits) and renders table, JSON or Markdown. |
| `internal/tail` | Polls a file, holds back partial lines, reopens on rotation and rewinds on truncation. |
| `internal/store` | Holds a bounded event window, recomputes findings after each ingest and fans updates out without blocking on slow subscribers. |
| `internal/server` | `GET /api/{meta,summary,findings,findings/{id},events,rules,stream}`, token guard, security headers and the embedded UI. |
| `internal/demo` | A scripted week that triggers every rule, plus a live trickle with occasional guessing campaigns. |

## Detection

A burst is a run of events in which no two neighbours are further apart than
`-gap` (10 minutes by default). Per source, a burst of failures across many
accounts with few attempts each is spraying; otherwise enough failures is
guessing. Per account, failures from many sources is distributed guessing.
A successful login preceded by failures from the same address within
`-lookback` is a probable takeover, and a later login for that account from an
internal address is an internal hop.

## Panel

Vanilla HTML, CSS and JavaScript embedded with `//go:embed`: no build step, no
external fonts or CDNs. The page subscribes to `/api/stream` (server-sent
events), appends live events immediately and refetches the summary at most
every 1.5 seconds. With `prefers-reduced-motion` the threat clock and the
attack trail render as still frames.
