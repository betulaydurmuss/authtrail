# Contributing

1. Use Go 1.25 and only the standard library.
2. Run `make test lint` before opening a pull request.
3. Every package under `internal/` keeps its tests next to it.
4. A new detection rule needs an entry in `detect.Rules()`, an ATT&CK technique
   from `internal/attack`, a test in `detect_test.go`, and a scripted case in
   `internal/demo` so the demo log exercises it.
5. Sample logs and tests use RFC 5737 documentation addresses
   (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), never real ones.
6. Commit messages follow Conventional Commits (`feat(detect): ...`).
