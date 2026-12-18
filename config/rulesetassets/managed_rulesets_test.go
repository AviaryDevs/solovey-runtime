package rulesetassets

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
)

func TestManagedIdentityAndSeedPathProjection(t *testing.T) {
	asset := compatibility.ManagedRuleSet{Tag: "managed", StoredPath: "rules/a.srs", RuntimePath: "/runtime/rules/a.srs"}
	config := []byte(`{"route":{"rule_set":[{"tag":"managed","type":"local","path":"rules/a.srs"},{"tag":"remote","type":"remote","initial_path":"rules/a.srs"}]}}`)
	if uses, err := Uses(config, asset); err != nil || !uses {
		t.Fatalf("managed asset was not selected: %v", err)
	}
	result, changed, err := Rewrite(config, asset, asset.RuntimePath)
	if err != nil || !changed || bytes.Count(result, []byte(asset.RuntimePath)) != 2 || !bytes.Contains(result, []byte(`"format":"binary"`)) {
		t.Fatalf("projection = %s, %v", result, err)
	}
	conflict := []byte(`{"route":{"rule_set":[{"tag":"managed","type":"remote","url":"https://example.invalid"}]}}`)
	if _, err := Uses(conflict, asset); err == nil {
		t.Fatal("conflicting resource was accepted")
	}
	if result, changed, err := Rewrite(conflict, asset, asset.RuntimePath); err == nil || changed || !bytes.Equal(result, conflict) {
		t.Fatal("rewrote operator-owned rule set")
	}
	if result, err := Prepare(conflict, asset, func() error {
		t.Fatal("conflicting definition reached asset preparation")
		return nil
	}); err == nil || result != nil {
		t.Fatal("conflicting definition did not stop runtime projection")
	}
	prepared := 0
	if result, err := Prepare(config, asset, func() error { prepared++; return nil }); err != nil || prepared != 1 || bytes.Count(result, []byte(asset.RuntimePath)) != 2 {
		t.Fatalf("selected asset not prepared and projected: %s (%d), %v", result, prepared, err)
	}
	if _, err := Prepare(config, asset, nil); err == nil {
		t.Fatal("selected asset without a preparer was admitted")
	}
}

func TestManagedGeositeRefreshUsesOnlyValidatedCacheOnDownloadFailure(t *testing.T) {
	dir := t.TempDir()
	asset := GeositeAsset{RuntimePath: filepath.Join(dir, "direct.srs"), SourcePath: filepath.Join(dir, "geosite.dat"), Category: "fixture", RefreshInterval: time.Hour}
	downloadErr := errors.New("fixture download unavailable")
	asset.Download = func(context.Context) ([]byte, error) { return nil, downloadErr }
	if err := asset.Ensure(context.Background()); !errors.Is(err, downloadErr) {
		t.Fatalf("missing asset: %v", err)
	}
	data := geositeCategoryFixture(geositeDomainTypeFixture(2))
	asset.Download = func(context.Context) ([]byte, error) { return data, nil }
	if err := asset.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(asset.SourcePath); err != nil || !bytes.Equal(raw, data) || !readyFile(asset.RuntimePath) {
		t.Fatal("published source or compiled data differs")
	}
	asset.Download = func(context.Context) ([]byte, error) { return nil, downloadErr }
	asset.RefreshInterval = 0
	if err := asset.Ensure(context.Background()); err != nil {
		t.Fatalf("verified stale cache was not usable: %v", err)
	}
	asset.Download = func(context.Context) ([]byte, error) { return nil, nil }
	if err := asset.Ensure(context.Background()); err == nil || !readyFile(asset.RuntimePath) {
		t.Fatal("invalid source did not fail without overwriting the verified cache")
	}
}
