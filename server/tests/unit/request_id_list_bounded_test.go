package unit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Every list of ids a handler reads from a request body has a ceiling. A
// request type field that holds ids (`[]string` and friends under a json name
// ending in `_ids`) is bounded when either
//   - its validate tag carries `max=N` (the request validator answers 400), or
//   - the handler in the same file passes it through `requestIDs(w, field,
//     &req.Field, max)`, the shared helper that removes duplicates and
//     answers 400 over a named maximum (or `requestOrderedIDs` for an order,
//     which answers 400 on a repeated id instead of removing it).
//
// A request type is a named struct whose name ends in Request, Input, Req or
// Body, or an anonymous struct declared inside a function (the `var req
// struct{...}` shape). Response and domain types are not checked. A field that
// is not a client-chosen id list goes into notRequestIDLists with a reason.

const handlerDir = "../../internal/infra/http/handler"

// boundedIDHelpers are the helper calls that bound an id list.
var boundedIDHelpers = map[string]bool{"requestIDs": true, "requestOrderedIDs": true}

// notRequestIDLists are id-list fields of request-shaped types that a client
// does not fill, keyed "file:Type.Field" (anonymous structs use "func").
var notRequestIDLists = map[string]string{
	"assistant_rest_tools.go:func.SensorIDs": "our own scan zones answer read back to name each sensor's zones; no request carries it",
	"mcp_answer.go:func.FindingIDs":          "the arguments of an MCP call, read back only to count them; the request body cap bounds them",
}

type idListField struct {
	file, owner, field string
	bounded            bool
}

func isIDListType(expr ast.Expr) bool {
	arr, ok := expr.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	switch el := arr.Elt.(type) {
	case *ast.Ident:
		return el.Name == "string"
	case *ast.SelectorExpr:
		return el.Sel.Name == "UUID" || el.Sel.Name == "ID"
	}
	return false
}

func jsonName(tag reflect.StructTag) string {
	name, _, _ := strings.Cut(tag.Get("json"), ",")
	return name
}

func isRequestTypeName(name string) bool {
	for _, s := range []string{"Request", "Input", "Req", "Body"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// validateMax reports whether the validate tag bounds the slice itself
// (a `max=` before any `dive`).
func validateMax(tag reflect.StructTag) bool {
	v := tag.Get("validate")
	if i := strings.Index(v, "dive"); i >= 0 {
		v = v[:i]
	}
	for _, part := range strings.Split(v, ",") {
		if strings.HasPrefix(part, "max=") || strings.HasPrefix(part, "len=") {
			return true
		}
	}
	return false
}

// helperFields returns the field names passed (as x.Field) to a bounding
// helper anywhere in the file (`&x.Field` or `x.Field`).
func helperFields(f *ast.File) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		id, ok := call.Fun.(*ast.Ident)
		if !ok || !boundedIDHelpers[id.Name] {
			return true
		}
		for _, a := range call.Args {
			if u, ok := a.(*ast.UnaryExpr); ok && u.Op == token.AND {
				a = u.X
			}
			if sel, ok := a.(*ast.SelectorExpr); ok {
				out[sel.Sel.Name] = true
			}
		}
		return true
	})
	return out
}

func collectFields(file string, st *ast.StructType, owner string, viaHelper map[string]bool, out *[]idListField) {
	for _, fld := range st.Fields.List {
		if fld.Tag == nil || len(fld.Names) == 0 || !isIDListType(fld.Type) {
			continue
		}
		raw, _ := strconv.Unquote(fld.Tag.Value)
		tag := reflect.StructTag(raw)
		name := jsonName(tag)
		if name != "ids" && !strings.HasSuffix(name, "_ids") {
			continue
		}
		for _, n := range fld.Names {
			*out = append(*out, idListField{
				file: file, owner: owner, field: n.Name,
				bounded: validateMax(tag) || viaHelper[n.Name],
			})
		}
	}
}

// requestIDListFields walks the handler package and returns every id-list
// field of a request-shaped type.
//
//nolint:gocognit // one AST walk
func requestIDListFields(t *testing.T, dir string) []idListField {
	t.Helper()
	var out []idListField
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, perr := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if perr != nil {
			t.Fatalf("parse %s: %v", name, perr)
		}
		viaHelper := helperFields(f)
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || !isRequestTypeName(ts.Name.Name) {
						continue
					}
					if st, ok := ts.Type.(*ast.StructType); ok {
						collectFields(name, st, ts.Name.Name, viaHelper, &out)
					}
				}
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if st, ok := n.(*ast.StructType); ok {
						collectFields(name, st, "func", viaHelper, &out)
					}
					return true
				})
			}
		}
	}
	return out
}

func TestRequestIDListsAreBounded(t *testing.T) {
	fields := requestIDListFields(t, handlerDir)
	if len(fields) < 20 {
		t.Fatalf("found only %d id-list request fields; the walk is broken", len(fields))
	}
	var unbounded []string
	seen := map[string]bool{}
	for _, f := range fields {
		key := f.file + ":" + f.owner + "." + f.field
		seen[key] = true
		if f.bounded {
			continue
		}
		if _, ok := notRequestIDLists[key]; ok {
			continue
		}
		unbounded = append(unbounded, key)
	}
	sort.Strings(unbounded)
	for _, k := range unbounded {
		t.Errorf("%s: id list read from a request with no ceiling; pass it through requestIDs (or requestOrderedIDs for an order) with a named maximum, or add `validate:\"max=N\"`", k)
	}
	for k := range notRequestIDLists {
		if !seen[k] {
			t.Errorf("notRequestIDLists entry %q no longer matches a field; remove it", k)
		}
	}
}
