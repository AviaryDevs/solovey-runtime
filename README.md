# Solovey Runtime

In-process Solovey execution library. The Network Planner compiles and admits
local resource plans from a Host intent and observed Platform facts. It does
not call the kernel or persist policy. Authority and the exact candidate fence
stay with the composing operation. `config/rules` validates route and DNS
rules against the selected provider and projects only proven legacy rule
upgrades. It does not write the original configuration or approve a candidate.

Run independent owner checks with `GOWORK=off`, `go mod verify` and
`go test -mod=readonly -race ./...`. To select Extended, run the same checks
with `-modfile=go.extended.mod` and run tests with `-tags shtorm_extended`.
The exact provider replacements belong to each consumer's build root; Go
does not inherit replacements from this library.
Library versions are build inputs, not Solovey product releases.

See [NOTICE.md](NOTICE.md) for source provenance and original commits.
