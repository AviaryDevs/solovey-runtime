# Solovey Runtime

In-process Solovey execution library. The Network Planner compiles and admits
local resource plans from a Host intent and observed Platform facts. It does
not call the kernel or persist policy. Authority and the exact candidate fence
stay with the composing operation.

Run the independent owner checks with `GOWORK=off go test -race ./...`.
Library versions are build inputs, not Solovey product releases.

See [NOTICE.md](NOTICE.md) for source provenance and original commits.
