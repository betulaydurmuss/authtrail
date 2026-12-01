<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="authtrail" width="360">
  </picture>
</p>

<p align="center">SSH and sudo authentication log analysis mapped to MITRE ATT&amp;CK, with a live panel.</p>

<p align="center">
  <a href="https://github.com/betulaydurmuss/authtrail/actions/workflows/ci.yml"><img src="https://github.com/betulaydurmuss/authtrail/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/betulaydurmuss/authtrail/actions/workflows/codeql.yml"><img src="https://github.com/betulaydurmuss/authtrail/actions/workflows/codeql.yml/badge.svg" alt="codeql"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <img src="https://img.shields.io/badge/dependencies-none-2fd4b4" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

![Overview](docs/screenshots/overview.png)

## What it does

authtrail reads OpenSSH and sudo lines from `auth.log`, `secure` or a short-format
journal export, splits them into bursts per source and per account, and raises
findings that map to ATT&CK techniques. It runs once over files (`scan`), follows a
growing log (`watch`), or serves a live panel (`serve`) that streams events over
server-sent events.

It is a single static binary built only on the Go standard library: no `go.sum`, no
runtime dependencies, nothing fetched by the panel.

| Rule | Fires when | Technique |
|---|---|---|
| `brute-force` | one source fails repeatedly against a few accounts | T1110.001 Password Guessing |
| `password-spray` | one source tries few passwords each across many accounts | T1110.003 Password Spraying |
| `user-enum` | one source probes many accounts that do not exist | T1087.001 Local Account |
| `distributed` | many sources fail against the same account | T1110 Brute Force |
| `success-after-failures` | a source that was failing finally logs in | T1078 Valid Accounts |
| `root-login` | an SSH session is accepted for root | T1078.003 Local Accounts |
| `off-hours` | a login is accepted outside working hours | T1078 Valid Accounts |
| `internal-hop` | a taken-over account logs in from an internal address | T1021.004 SSH |
| `sudo-shell` | sudo starts an interactive shell | T1548.003 Sudo and Sudo Caching |
| `sudo-denied` | sudo rejects a user | T1548.003 Sudo and Sudo Caching |

## Architecture

```mermaid
flowchart LR
  L[auth.log / secure / journal] --> P[parse]
  T[tail] --> P
  P --> S[store]
  S --> D[detect]
  D --> S
  S --> R[report]
  R --> CLI[table / json / markdown]
  S --> H[server: API + SSE]
  H --> UI[embedded panel]
```

Details in [docs/architecture.md](docs/architecture.md).

## Screenshots

| Attack trail | Heatmap |
|---|---|
| ![Attack trail](docs/screenshots/trail.png) | ![Heatmap](docs/screenshots/heatmap.png) |
| **Findings** | **Finding detail** |
| ![Findings](docs/screenshots/findings.png) | ![Finding detail](docs/screenshots/finding.png) |
| **ATT&CK matrix** | **Sources** |
| ![ATT&CK](docs/screenshots/attack.png) | ![Sources](docs/screenshots/sources.png) |
| **Event log** | **About** |
| ![Event log](docs/screenshots/events.png) | ![About](docs/screenshots/about.png) |

## Install

```bash
go install github.com/betulaydurmuss/authtrail/cmd/authtrail@latest
```

Or download a binary from [Releases](https://github.com/betulaydurmuss/authtrail/releases), or build the container:

```bash
docker compose -f deploy/docker-compose.yml up --build   # panel on http://127.0.0.1:8740/?token=change-me
```

## Usage

```bash
authtrail scan /var/log/auth.log                         # table
authtrail scan -format json /var/log/auth.log.1 -        # several files, "-" is stdin
authtrail scan -format markdown -min-severity medium auth.log > report.md
authtrail scan -fail-on high auth.log                    # exit 1 for CI or cron

authtrail watch /var/log/auth.log                        # print findings as they appear
authtrail serve -follow /var/log/auth.log                # live panel on 127.0.0.1:8740
authtrail serve -demo                                    # synthetic week plus a live trickle

authtrail demo -out testdata/demo.log                    # write the synthetic log
authtrail rules                                          # rules and techniques
```

Tuning flags shared by `scan`, `watch` and `serve`: `-gap`, `-lookback`, `-brute`,
`-spray-users`, `-work-hours 7-21`, and `-year` for classic syslog stamps that omit it.

```text
$ authtrail scan -min-severity high testdata/demo.log
authtrail: 1067 lines, 1067 events, 2026-11-24 00:08:00 to 2026-11-30 20:08:14
failed 634  accepted 61  invalid 369  sudo 3  sources 154  accounts 60  risk 100/100

SEVERITY  RULE                    TECHNIQUE  SOURCE         COUNT  FIRST SEEN           SUMMARY
CRITICAL  success-after-failures  T1078      203.0.113.45   15     2026-11-29 23:31:00  203.0.113.45 logged in as deploy after 14 failures
HIGH      root-login              T1078.003  198.51.100.31  1      2026-11-24 09:15:00  root logged in from 198.51.100.31 with publickey
HIGH      brute-force             T1110.001  203.0.113.45   96     2026-11-25 02:04:00  203.0.113.45 failed 96 times against root
HIGH      password-spray          T1110.003  203.0.113.77   24     2026-11-27 14:00:00  203.0.113.77 tried 24 accounts with 1.0 attempts each
HIGH      distributed             T1110      -              48     2026-11-28 18:10:00  16 sources failed 48 times against admin
HIGH      internal-hop            T1021.004  10.0.4.12      1      2026-11-29 23:40:00  deploy moved on from 10.0.4.12 after the account was taken over
```

## Security note

authtrail is passive: it reads logs and never sends traffic anywhere. The panel
exposes log contents, so `serve` listens on loopback only and refuses any other
address unless `-allow-remote` is passed. When exposing it, set `-token` (or
`AUTHTRAIL_TOKEN`); the token is compared in constant time. The demo data and
every test use only RFC 5737 documentation addresses. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), Copyright (c) 2026 Betülay Durmuş
