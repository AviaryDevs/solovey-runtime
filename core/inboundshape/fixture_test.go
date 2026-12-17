package inboundshape

import (
	"context"
	"encoding/json"

	contract "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

// This builds provider JSON for fixtures only, not a persistence adapter.
func configuredFixture(in Source) ([]byte, error) {
	parts := make(map[string]json.RawMessage)
	if len(in.Options) > 0 {
		if err := json.Unmarshal(in.Options, &parts); err != nil {
			return nil, err
		}
	}
	if parts == nil {
		parts = make(map[string]json.RawMessage)
	}
	parts["type"], _ = json.Marshal(in.Type)
	parts["tag"], _ = json.Marshal(in.Tag)
	if in.TLS != nil {
		parts["tls"] = in.TLS.Server
	}
	return json.Marshal(parts)
}

func exactIdentity(withUTLS bool) contract.CoreRuntimeIdentityV1 {
	revision := "fixture-no-utls"
	if withUTLS {
		revision = "fixture-utls"
	}
	return contract.CoreRuntimeIdentityV1{WithUTLS: withUTLS, IdentityRevision: revision}
}

func buildSnapshot(in Source, refs int64, identity contract.CoreRuntimeIdentityV1, reader EffectiveInboundReader, principals ...int) contract.InboundFallbackSnapshotV1 {
	content, _ := configuredFixture(in)
	digest, _ := DigestConfigured(context.Background(), content)
	count := 0
	if len(principals) > 0 {
		count = principals[0]
	}
	return buildSnapshotWithRuntimeDigest(in, refs, identity, reader, count, digest)
}

func buildSnapshotWithRuntimeDigest(in Source, refs int64, identity contract.CoreRuntimeIdentityV1, reader EffectiveInboundReader, principals int, digest string) contract.InboundFallbackSnapshotV1 {
	in.Configured, _ = configuredFixture(in)
	in.TLSReferenceCount, in.PrincipalCount, in.ExpectedRuntimeDigest = refs, principals, digest
	return Inspect(in, identity, reader, CapabilityPolicy{
		ResolverRevision: "fixture-resolver", Verify: func(v contract.CoreRuntimeIdentityV1) bool {
			return v.IdentityRevision == "fixture-utls" || v.IdentityRevision == "fixture-no-utls"
		},
	})
}
