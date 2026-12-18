package formats

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The client serializers relocate the reviewed Product Direct sites without
// authorizing any new defaults, omissions, or fallbacks.
func TestDirectPolicyBudget(t *testing.T) {
	want := map[string]struct {
		count  int
		digest string
	}{
		"clash.go:RenderClash":           {2, "7b6de9a1801b5ed696bbdd88287168809af2118f980f54367582a0af75818d23"},
		"xray.go:RenderXray":             {2, "66698f8709e02fa41357be7b7229da149b0fe03b44b49466cbaaf95038b779ac"},
		"json.go:ApplyJSONOptions":       {1, "627c5a1516253e119415871de880fa3f4b799c6b60e20e959decfd4570b6090e"},
		"json.go:insertDirectRouteRules": {1, "ceea05376850dce9b932593480876b3cb461c8314e42a5c5238696cddb33a37a"},
		"json.go:jsonRuntimeOutbound":    {2, "517f382868840ab7ace71c15b60a5659284c014b72046314f70a12efdbfc06ea"},
	}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range files {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			if _, ok := declaration.(*ast.GenDecl); ok {
				if directSites(declaration) != 0 {
					t.Errorf("%s: unreviewed Direct policy in package declaration", name)
				}
				continue
			}
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || directSites(fn) == 0 {
				continue
			}
			key := name + ":" + fn.Name.Name
			limit := want[key]
			delete(want, key)
			var source bytes.Buffer
			if err := format.Node(&source, token.NewFileSet(), fn); err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(source.Bytes()))
			if fn.Recv != nil || directSites(fn) != limit.count || digest != limit.digest {
				t.Errorf("%s: unreviewed Direct policy (%d sites, %s)", key, directSites(fn), digest)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("reviewed Direct declarations missing: %v", want)
	}
}

func directSites(node ast.Node) int {
	n := 0
	ast.Inspect(node, func(child ast.Node) bool {
		switch value := child.(type) {
		case *ast.BasicLit:
			if value.Kind == token.STRING {
				literal, _ := strconv.Unquote(value.Value)
				if literal == "direct" {
					n++
				}
			}
		case *ast.Ident:
			if value.Name == "FailoverFinalDirect" {
				n++
			}
		}
		return true
	})
	return n
}
