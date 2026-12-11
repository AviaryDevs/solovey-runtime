package tagrefs

import (
	"fmt"
	"sort"
	"strings"
)

// TagReference describes one stored configuration site that points at a tag.
// Lazy references are resolved by sing-box at use time. Eager references are
// captured when an adapter is built, so replacing that adapter needs a restart.
type TagReference struct {
	Kind    string
	Locator string
	Lazy    bool
}

func Eager(refs []TagReference) []TagReference {
	eager := make([]TagReference, 0, len(refs))
	for _, ref := range refs {
		if !ref.Lazy {
			eager = append(eager, ref)
		}
	}
	return eager
}

func FormatError(entityKind string, tag string, refs []TagReference) error {
	locators := make([]string, 0, len(refs))
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if _, ok := seen[ref.Locator]; ok {
			continue
		}
		seen[ref.Locator] = struct{}{}
		locators = append(locators, ref.Locator)
	}
	sort.Strings(locators)

	hint := "remove the reference or point it to another " + entityKind + " first"
	if entityKind == "outbound" || entityKind == "endpoint" {
		hint = "remove the reference or point it to another outbound (for example direct) first"
	}
	return fmt.Errorf("%s %q is still referenced by: %s; %s",
		entityKind, tag, strings.Join(locators, ", "), hint)
}
