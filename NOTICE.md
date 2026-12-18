# Notices

This module is distributed under GPL-3.0, as was the Solovey UI source from
which it was extracted. Original authorship and notices remain applicable:
see the [original notices](https://github.com/AviaryDevs/solovey-ui/blob/ef62c911cd870b3c4eba54a769f0ba659ddc568d/NOTICE.md).

The planner and its tests came from the original
[`network/planner`](https://github.com/AviaryDevs/solovey-ui/tree/ef62c911cd870b3c4eba54a769f0ba659ddc568d/network/planner)
at the recorded commit. Its path-filtered Git ancestry retains original
authors, dates and references to the exact GitHub commits (`Original-Commit`
trailers). The imported commits exclude unrelated parts of the Panel.

The route and DNS rule checker, diagnostics, rule budget, and the immutable
legacy test inputs come from the original
[`internal/singbox`](https://github.com/AviaryDevs/solovey-ui/tree/ef62c911cd870b3c4eba54a769f0ba659ddc568d/internal/singbox).
Their path-filtered ancestry and original commit trailers are retained as well.

Core, provider observation, the SSM cache and associated verification come
from Solovey UI at the same baseline. The log output check and tests originate
in its `config/logging` package. Security random primitives and the Sudoku
test inputs include the filtered history of the corresponding public
[Backend sources](https://github.com/AviaryDevs/solovey-backend/tree/2465073983a7496b1c7b5ee45aca83e656616574).
The imported trees and their `Original-Commit` links are preserved as Git
ancestry; Panel authorization, credentials delivery and release pins remain
with their own composition and policy owners.

Local configuration document and runtime section composition, listener and
routing defaults validation, and rule-set tags derive from the
[Product configuration sources](https://github.com/AviaryDevs/solovey-ui/tree/808c20303149d8ce8ccdff4700b228ee7b40bbef/internal/singbox/config).
The filtered ancestry retains source authorship and `Original-Commit` links;
the relocation commit records the unmodified blobs before package adaptation.

Ordered local entity application and its regression suite came from the
[Product apply sources](https://github.com/AviaryDevs/solovey-ui/tree/808c20303149d8ce8ccdff4700b228ee7b40bbef/internal/singbox/apply).
The import preserves original authorship and the source commit reference;
the relocation is byte-identical and precedes the persistence adapter change.

Core TCP proxy and Shadowsocks UDP challenge transactions and tests came from
[Panel Core inbound control](https://github.com/AviaryDevs/solovey-ui/tree/8e8fc19079f0ae69774f78489910d6f4d1568ef9/service/coreinboundcontrol).
The filtered ancestry and the byte-identical relocation retain the original
authors, dates and `Original-Commit` trailers. Admission and storage tests
remain with the Panel consumer.

Subscription parsers, wire codecs and their tests came from the
[Product subscription sources](https://github.com/AviaryDevs/solovey-ui/tree/694f0c3149fb0169f12f671c8855f28b0cd36e59/internal/subscriptions).
The history imports retain authors, dates and exact source commit references.
The relocation commits preserve the source blobs before binding to public
interfaces. Panel storage and publication authority remain with the consumer.

The full candidate pipeline, entity eligibility, managed Rule Set assets,
client generation and Core binding checks derive from the
[accepted Panel sources](https://github.com/AviaryDevs/solovey-ui/tree/a3aadae5b42675a809c9b41b9599a1dc99c914f7).
Their history is preserved in the path-filtered ancestry and unmodified
relocations `5962f176`, `98160f26` and `80606080`. Native Inbound group member
projection also retains its Panel file history at `5efd9b8`. Tests that exercise
a consumer's SQL, publisher, credential ownership or installation remain there.
