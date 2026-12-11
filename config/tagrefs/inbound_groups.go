package tagrefs

import (
	"fmt"

	"github.com/AviaryDevs/solovey-runtime/config/groupcomposition"
)

func ScanInboundGroups(rows []Entity, tag string) ([]TagReference, error) {
	var refs []TagReference
	for _, row := range rows {
		members, err := groupcomposition.InboundMembers(row.Type, row.Options)
		if err != nil {
			return nil, err
		}
		for _, member := range members {
			if member == tag {
				refs = append(refs, TagReference{Kind: "inbound group", Locator: fmt.Sprintf("inbound %q (inbounds)", row.Tag)})
			}
		}
	}
	return refs, nil
}
