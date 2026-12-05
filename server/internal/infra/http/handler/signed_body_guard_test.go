package handler

// A signed sensor request's body is checked against its Content-Digest as it
// is read: the read that reaches the end fails on a mismatch
// (sensorsig.VerifyingBody). So every route a signed request reaches must read
// the whole body before it acts on it. A json.Decoder on the body, or any
// incremental read, would act on bytes the check has not covered, or never
// reach the end at all. A check at Close would come too late: net/http closes
// the body after the handler has returned, after every write it made.
//
// This guard reads the routes those authenticators mount (routes/sensor_v2.go,
// and POST /api/v1/validation/evidence), walks every function of this package
// they reach, and fails when one of them touches the request body other than
// through a reader that reads it whole before returning.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// signedRouteReceivers maps the variable names mountSensorV2 mounts handlers
// on to their types. A new name means a new kind of handler on the signed
// route group: add it here, after checking its body reads.
var signedRouteReceivers = map[string]string{
	"h":   "SensorResultsV2Handler",
	"ctl": "SensorControlV2Handler",
	"c":   "SensorContentV2Handler",
	"f":   "FeedRelayHandler",
	"e":   "EdgeSyncUploadHandler",
	"l":   "LookupJobHandler",
}

// wholeBodyReaders are the functions allowed to touch the request body: each
// reads it to the end (or refuses it as too large) before it returns, and its
// caller acts only on what it returned.
var wholeBodyReaders = map[string]string{
	"readWholeBody":                          "io.ReadAll to the end, bounded",
	"decodeControl":                          "io.ReadAll(LimitReader(max+1)): the end, or refused as too large",
	"readSmallBody":                          "io.ReadAll(LimitReader(max+1)): the end, or refused as too large",
	"readSignedBody":                         "v3 binding: io.ReadAll, then the digest, before the call",
	"SensorControlV2Handler.PutConfigReport": "io.ReadAll(LimitReader(max+1)) before RegisterConfigReport",
	"SensorControlV2Handler.PutManifest":     "io.ReadAll(LimitReader(max+1)) before the manifest is stored",
	"SensorControlV2Handler.TaskSecrets":     "io.ReadAll(LimitReader(max+1)) before secrets are resolved",
	"FeedRelayHandler.Upload":                "feedrelay.Service.Receive copies the whole file into memory and checks its sha-256 before the spool write",
	"EdgeSyncUploadHandler.Upload":           "edgesync.Service.Receive copies the whole object into memory and checks its length and sha-256 before the spool write",
	"SensorResultsV2Handler.AuthenticateV3":  "authenticator, reads nothing itself",
	"SensorResultsV2Handler.Authenticate":    "authenticator, reads nothing itself",
}

type pkgFuncs struct {
	byName map[string]*ast.FuncDecl // "fn" or "Type.Method"
}

func recvType(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func loadHandlerPackage(t *testing.T) pkgFuncs {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	p := pkgFuncs{byName: map[string]*ast.FuncDecl{}}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := fd.Name.Name
			if rt := recvType(fd); rt != "" {
				key = rt + "." + key
			}
			p.byName[key] = fd
		}
	}
	return p
}

// mountedHandlers returns "Type.Method" for every handler mountSensorV2 mounts.
func mountedHandlers(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "routes", "sensor_v2.go"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "sensor_v2.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var mount *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "mountSensorV2" {
			mount = fd
		}
	}
	if mount == nil {
		t.Fatal("mountSensorV2 not found")
	}
	seen := map[string]bool{}
	ast.Inspect(mount.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "GET", "PUT", "POST", "DELETE", "PATCH":
		default:
			return true
		}
		if len(call.Args) < 2 {
			return true
		}
		hs, ok := call.Args[1].(*ast.SelectorExpr)
		if !ok {
			t.Errorf("route %s: handler is not a method value; extend the guard", sel.Sel.Name)
			return true
		}
		recv, ok := hs.X.(*ast.Ident)
		if !ok {
			t.Errorf("route handler %s: unexpected receiver; extend the guard", hs.Sel.Name)
			return true
		}
		typ, known := signedRouteReceivers[recv.Name]
		if !known {
			t.Errorf("mountSensorV2 mounts a handler on %q, which the guard does not know: add its type to signedRouteReceivers after checking its body reads", recv.Name)
			return true
		}
		seen[typ+"."+hs.Sel.Name] = true
		return true
	})
	out := make([]string, 0, len(seen)+1)
	for k := range seen {
		out = append(out, k)
	}
	// POST /api/v1/validation/evidence (IngestHandler.AuthenticateSource).
	out = append(out, "ValidationHandler.IngestEvidence")
	sort.Strings(out)
	return out
}

// calls returns the package functions and the methods of known handler types
// fd calls by name.
func calls(fd *ast.FuncDecl, p pkgFuncs, types map[string]bool) []string {
	var out []string
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if _, ok := p.byName[fn.Name]; ok {
				out = append(out, fn.Name)
			}
		case *ast.SelectorExpr:
			for typ := range types {
				if _, ok := p.byName[typ+"."+fn.Sel.Name]; ok {
					out = append(out, typ+"."+fn.Sel.Name)
				}
			}
		}
		return true
	})
	return out
}

// touchesBody reports whether fd reads a request's Body (r.Body, req.Body).
func touchesBody(fd *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Body" {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "r" || id.Name == "req") {
			found = true
		}
		return true
	})
	return found
}

func TestSignedRoutesReadTheWholeBodyBeforeActing(t *testing.T) {
	p := loadHandlerPackage(t)
	roots := mountedHandlers(t)
	if len(roots) < 20 {
		t.Fatalf("found only %d signed-route handlers: the guard no longer reads the routes", len(roots))
	}
	types := map[string]bool{"ValidationHandler": true}
	for _, typ := range signedRouteReceivers {
		types[typ] = true
	}

	visited := map[string]bool{}
	queue := append([]string(nil), roots...)
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if visited[name] {
			continue
		}
		visited[name] = true
		fd, ok := p.byName[name]
		if !ok {
			if slicesContains(roots, name) {
				t.Errorf("mounted handler %s not found in the handler package", name)
			}
			continue
		}
		if _, vetted := wholeBodyReaders[name]; vetted {
			continue // reads the whole body; what it calls gets bytes, not the stream
		}
		if touchesBody(fd) {
			t.Errorf("%s reads the request body directly on a signed sensor route: read it with readWholeBody (or another whole-body reader) before acting", name)
		}
		queue = append(queue, calls(fd, p, types)...)
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
