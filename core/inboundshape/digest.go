package inboundshape

import (
	"context"

	"github.com/AviaryDevs/solovey-runtime/core/registry"
	"github.com/sagernet/sing-box/option"
)

// DigestConfigured parses and re-encodes the inbound with the selected provider.
// This is not a raw JSON digest and never attests a live runtime by itself.
func DigestConfigured(ctx context.Context, content []byte) (string, error) {
	parseContext := registry.Context(ctx)
	var inbound option.Inbound
	if err := inbound.UnmarshalJSONContext(parseContext, content); err != nil {
		return "", err
	}
	return DigestParsed(parseContext, inbound)
}

// DigestParsed uses the same canonical bytes when an inbound is already parsed.
func DigestParsed(ctx context.Context, inbound option.Inbound) (string, error) {
	content, err := inbound.MarshalJSONContext(ctx)
	if err != nil {
		return "", err
	}
	return digestBytes(content), nil
}
