package parser

import (
	"context"
	"errors"
	"github.com/AviaryDevs/solovey-host/subscriptions/canonical"
	"github.com/AviaryDevs/solovey-host/subscriptions/parseport"
	suburi "github.com/AviaryDevs/solovey-runtime/subscriptions/uri"
)

// SourceParser adapts the existing shared parsers to bounded Component input.
// Parsing creates no publisher, source worker, registration or runtime writer.
type SourceParser struct {
	// Warning is an optional diagnostic sink for the caller's legacy format path.
	Warning func(...any)
}

func (s SourceParser) warn(args ...any) {
	if s.Warning != nil {
		s.Warning(args...)
	}
}

var _ parseport.Parser = SourceParser{}

func (s SourceParser) Parse(ctx context.Context, content []byte, options parseport.Options) (parseport.Result, error) {
	if ctx == nil {
		return parseport.Result{}, errors.New("subscription parser context is required")
	}
	if err := ctx.Err(); err != nil {
		return parseport.Result{}, err
	}
	input := string(content)
	parseOptions := ParseOptions{GroupAdaptation: options.GroupAdaptation, ConversionPolicy: options.ConversionPolicy}
	var outbounds []map[string]any
	var err error
	switch options.Format {
	case canonical.FormatXray:
		outbounds, err = ParseXrayOutboundsWithOptions(input, parseOptions)
	case canonical.FormatClash:
		outbounds, err = ParseClashOutboundsWithOptions(input, parseOptions)
	case canonical.FormatSingBox:
		outbounds, err = s.ParseSingBoxOutbounds(input)
	case canonical.FormatURI:
		outbounds, err = ParseExternalLinkOutbounds(input, suburi.Parse)
	default:
		return parseport.Result{}, errors.New("unsupported subscription source format")
	}
	if err != nil {
		return parseport.Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return parseport.Result{}, err
	}
	return parseport.Result{Outbounds: outbounds, Canonical: canonical.ObserveOutbounds(options.Format, outbounds)}, nil
}
