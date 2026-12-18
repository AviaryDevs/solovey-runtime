// Package rulesetassets prepares a caller-admitted managed rule set. It does
// not choose sources, grant download authority, or select storage paths.
package rulesetassets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/AviaryDevs/solovey-platform/durablefs"
	"github.com/AviaryDevs/solovey-runtime/config/baseconfig"
	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// GeositeAsset prepares one managed local SRS from a V2Ray geosite category.
// Download must enforce the composer's source, transport and size policy.
type GeositeAsset struct {
	RuntimePath     string
	SourcePath      string
	Category        string
	RefreshInterval time.Duration
	Download        func(context.Context) ([]byte, error)
}

func (a GeositeAsset) Ensure(ctx context.Context) error {
	ready := readyFile(a.RuntimePath)
	if ready {
		if info, err := os.Stat(a.RuntimePath); err == nil && time.Since(info.ModTime()) < a.RefreshInterval {
			return nil
		}
	}
	if a.Download == nil {
		return errors.New("managed geosite source is unavailable")
	}
	data, err := a.Download(ctx)
	if err != nil {
		if ready {
			return nil
		}
		return err
	}
	compiled, err := CompileGeosite(data, a.Category)
	if err != nil {
		return err
	}
	if err := durablefs.WriteCacheFile(a.SourcePath, data, 0o644); err != nil {
		return err
	}
	if err := durablefs.WriteCacheFile(a.RuntimePath, compiled, 0o644); err != nil {
		return err
	}
	if !readyFile(a.RuntimePath) {
		return errors.New("compiled RU smart rule-set did not validate")
	}
	return nil
}

func ValidSRS(source io.Reader) bool {
	set, err := srs.Read(source, false)
	if err != nil {
		return false
	}
	plain, err := set.Upgrade()
	return err == nil && len(plain.Rules) > 0
}

func readyFile(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	return ValidSRS(file)
}

func readRawString(object map[string]json.RawMessage, key string) string {
	var value string
	_ = json.Unmarshal(object[key], &value)
	return value
}

func Uses(data json.RawMessage, asset compatibility.ManagedRuleSet) (bool, error) {
	var top struct {
		Route struct {
			RuleSet []map[string]json.RawMessage `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return false, err
	}
	uses := false
	for i, ruleSet := range top.Route.RuleSet {
		tags, err := baseconfig.RuleSetTags(ruleSet["tag"])
		if err != nil {
			return false, err
		}
		if finding := asset.IdentityFinding(ruleSet, tags, fmt.Sprintf("route.rule_set[%d]", i)); finding != nil {
			return false, diagnostics.FirstError([]diagnostics.Finding{*finding})
		}
		for _, tag := range tags {
			uses = uses || tag == asset.Tag
		}
		initial := readRawString(ruleSet, "initial_path")
		uses = uses || initial != "" && (initial == asset.StoredPath || initial == asset.RuntimePath)
	}
	return uses, nil
}

func Rewrite(data json.RawMessage, asset compatibility.ManagedRuleSet, path string) (json.RawMessage, bool, error) {
	var top map[string]any
	if err := json.Unmarshal(data, &top); err != nil {
		return data, false, err
	}
	route, ok := top["route"].(map[string]any)
	if !ok {
		return data, false, nil
	}
	ruleSets, ok := route["rule_set"].([]any)
	if !ok {
		return data, false, nil
	}

	changed := false
	for _, item := range ruleSets {
		ruleSet, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if initial := stringAny(ruleSet["initial_path"]); initial != "" && (initial == asset.StoredPath || initial == asset.RuntimePath) {
			if initial != path {
				ruleSet["initial_path"] = path
				changed = true
			}
		}
		rawTag, _ := json.Marshal(ruleSet["tag"])
		tags, _ := baseconfig.RuleSetTags(rawTag)
		managed := false
		for _, tag := range tags {
			managed = managed || tag == asset.Tag
		}
		if !managed {
			continue
		}
		var owned map[string]json.RawMessage
		encoded, _ := json.Marshal(ruleSet)
		_ = json.Unmarshal(encoded, &owned)
		if finding := asset.IdentityFinding(owned, tags, "route.rule_set"); finding != nil {
			return data, false, diagnostics.FirstError([]diagnostics.Finding{*finding})
		}
		if stringAny(ruleSet["type"]) != C.RuleSetTypeLocal {
			ruleSet["type"] = C.RuleSetTypeLocal
			changed = true
		}
		if stringAny(ruleSet["format"]) != C.RuleSetFormatBinary {
			ruleSet["format"] = C.RuleSetFormatBinary
			changed = true
		}
		if stringAny(ruleSet["path"]) != path {
			ruleSet["path"] = path
			changed = true
		}
	}
	if !changed {
		return data, false, nil
	}
	rewritten, err := json.Marshal(top)
	if err != nil {
		return data, false, err
	}
	return rewritten, true, nil
}

func stringAny(value any) string {
	if str, ok := value.(string); ok {
		return str
	}
	return ""
}

func CompileGeosite(data []byte, category string) ([]byte, error) {
	domains, err := readV2RayGeositeCategory(data, category)
	if err != nil {
		return nil, err
	}

	var headless option.DefaultHeadlessRule
	for _, domain := range domains {
		value := strings.TrimSpace(domain.Value)
		if value == "" {
			continue
		}
		switch domain.Type {
		case v2rayDomainTypePlain:
			headless.DomainKeyword = append(headless.DomainKeyword, value)
		case v2rayDomainTypeRegex:
			headless.DomainRegex = append(headless.DomainRegex, value)
		case v2rayDomainTypeDomain:
			headless.DomainSuffix = append(headless.DomainSuffix, value)
		case v2rayDomainTypeFull:
			headless.Domain = append(headless.Domain, value)
		default:
			return nil, fmt.Errorf("unsupported geosite domain type:  %d", domain.Type)
		}
	}
	if len(headless.Domain) == 0 && len(headless.DomainSuffix) == 0 && len(headless.DomainKeyword) == 0 && len(headless.DomainRegex) == 0 {
		return nil, fmt.Errorf("geosite category  %s  is empty", category)
	}

	plain := option.PlainRuleSet{
		Rules: []option.HeadlessRule{
			{
				Type:           C.RuleTypeDefault,
				DefaultOptions: headless,
			},
		},
	}
	var output bytes.Buffer
	if err := srs.Write(&output, plain, C.RuleSetVersion2); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
