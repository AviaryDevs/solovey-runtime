# Embedded Core source observation

A `Catalog` compares the running build's observed engine module, replacement,
version and checksum with build inputs supplied by its consumer. The helper
also binds the source projection to a revision, which the live selection
lease rechecks before any provider operation.

A module checksum is not artifact trust. A build with no catalog, missing
metadata or an unrecognized tuple has no verified source. Do not pass request
or configuration data as a catalog. Product and headless build roots choose
their own immutable module requirements and replacements; the fixtures here
exercise the accepted standalone Runtime test inputs, not a release catalog.
