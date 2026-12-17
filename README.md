# Solovey Runtime

In-process Solovey execution library. The Network Planner compiles and admits
local resource plans from a Host intent and observed Platform facts. It does
not call the kernel or persist policy. Authority and the exact candidate fence
stay with the composing operation. `config/rules` validates route and DNS
rules against the selected provider and projects only proven legacy rule
upgrades. It does not write the original configuration or approve a candidate.
`config/baseconfig` validates and assembles native configuration sections from
caller-supplied data. Panel SQL, transactions and managed asset acquisition stay
with the composer; the shared library does not depend on those adapters.
`core/entityapply` applies persisted local changes in dependency order through
a consumer-supplied row resolver. The composer retains transactions, publication,
and recovery.

`core/runtime` composes a single embedded provider, owns its generation,
applies local managed objects, and releases resources on failed start or stop.
The consumer supplies its log and IP observation adapters, the owned cache
directory, and trusted build input for provider source verification. Runtime
does not use a Panel store, install an engine or grant caller authority.

`core/localproxyprobe` executes SOCKS, HTTP proxy and Shadowsocks challenges
through an already admitted Core listener and an ephemeral loopback sink.
The caller still owns listener and lease admission, credential hydration,
pre/post execution revision checks and evidence publication.

`subscriptions/parser` implements the Host parsing port for URI lists and
sing-box, Xray and Clash documents. `subscriptions/uri` owns the wire codec
and client-link rendering. Neither fetches network content, selects stored
credentials, or registers a publisher or component.

`core/inboundmutation` edits native Reality and Trojan fallback targets and
returns exact before-images. Transaction ordering, authority and checkpoint
storage remain with the consumer. `network/planner.ProtectionPort` binds
the same planner and private acceptance receipts to a typed component port.

Run independent owner checks with `GOWORK=off`, `go mod verify`, and the race
test matrix in [Runtime source CI](.github/workflows/source.yml). The matrix
uses the actual Official and Extended feature tags, including QUIC. Extended
uses `go.extended.mod` and its own sums without changing the Official lock.
The exact provider replacements belong to each consumer's build root; Go
does not inherit replacements from this library.
Library versions are build inputs, not Solovey product releases.

See [NOTICE.md](NOTICE.md) for source provenance and original commits.
