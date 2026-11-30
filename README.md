# authtrail

SSH and sudo authentication log analysis mapped to MITRE ATT&CK, with a live panel.

[![ci](https://github.com/betulaydurmuss/authtrail/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/authtrail/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.25-00ADD8)
![License](https://img.shields.io/badge/license-MIT-blue)

## What it does

authtrail reads OpenSSH and sudo lines from `auth.log`, `secure` or a short-format journal export,
groups them into bursts per source and per account, and raises findings: password guessing,
password spraying, account enumeration, distributed guessing, a login after failures, direct root
logins, off-hours logins, an internal SSH hop after a takeover, sudo to a shell and denied sudo.
Every finding maps to an ATT&CK technique. It uses only the Go standard library.

## Architecture

```
auth.log ──> parse ──> store ──> detect ──> report (table | json | markdown)
   │                    │
 tail (follow)          └──> server ── JSON API + SSE ──> embedded panel
```

## Usage

```bash
go install github.com/betulaydurmuss/authtrail/cmd/authtrail@latest

authtrail scan /var/log/auth.log                     # table
authtrail scan -format markdown -fail-on high auth.log
authtrail watch /var/log/auth.log                    # print findings as they appear
authtrail serve -follow /var/log/auth.log            # panel on http://127.0.0.1:8740
authtrail serve -demo                                # synthetic week plus live trickle
authtrail demo -out testdata/demo.log                # write the synthetic log
authtrail rules                                      # rules and techniques
```

The panel has an overview with a risk gauge and a 24-hour threat clock, an attack trail flow
(sources to accounts), a weekday by hour heatmap, findings with evidence, sources, an ATT&CK matrix
and a live event log.

## Security note

authtrail is passive and never sends traffic. The panel exposes log contents, so `serve` listens on
loopback only and refuses any other address unless `-allow-remote` is passed; use it with `-token`
(or `AUTHTRAIL_TOKEN`). Demo data uses only RFC 5737 documentation addresses.

## License

MIT, Copyright (c) 2026 Betülay Durmuş
