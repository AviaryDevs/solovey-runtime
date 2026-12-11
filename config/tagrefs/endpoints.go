package tagrefs

import "fmt"

// MarkEndpointReferences records that the default outbound captures an
// endpoint at construction. Endpoint replacement cannot rebind that pointer.
func MarkEndpointReferences(refs []TagReference) []TagReference {
	for index := range refs {
		if refs[index].Kind == "route final" {
			refs[index].Lazy = false
		}
	}
	return refs
}

type ReloadRejection struct {
	Tag        string
	References []TagReference
}

func (e *ReloadRejection) ReasonCode() string { return "FULL_RESTART_REQUIRED" }
func (e *ReloadRejection) Error() string {
	return fmt.Sprintf("%s: endpoint %q is captured at construction", e.ReasonCode(), e.Tag)
}
