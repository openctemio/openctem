package postgres

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A list read with LIMIT and OFFSET needs a last sort key that no two rows
// share, else rows that tie may change places between two pages: one shows
// twice, another never. The last key is the row's id. Everything else stands
// in testdata/paged_order.txt, one line each:
//
//	unique  <function>  <order>  <why no two rows tie>
//	open    <function>  <order>
//
// A new line of the first kind needs its reason. The open ones are faults to
// fix; that part only gets shorter. A line whose query is gone or fixed fails
// the test, so that it leaves the file.
const pagedOrderFile = "testdata/paged_order.txt"

func TestPagedQueries_LastSortKeyIsUnique(t *testing.T) {
	found := map[string]bool{}
	for _, root := range []string{"../../../internal", "../../../pkg"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			orders, err := pagedOrders(src)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			for _, o := range orders {
				found[strings.TrimPrefix(filepath.ToSlash(path), "../../../")+" "+o] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(pagedOrderFile)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		switch {
		case cols[0] == "open" && len(cols) == 3, cols[0] == "unique" && len(cols) == 4 && cols[3] != "":
			listed[cols[1]+"\t"+cols[2]] = true
		default:
			t.Errorf("%s: not a line of this file: %q", pagedOrderFile, line)
		}
	}

	var missing, gone []string
	for o := range found {
		if !listed[o] {
			missing = append(missing, o)
		}
	}
	for o := range listed {
		if !found[o] {
			gone = append(gone, o)
		}
	}
	slices.Sort(missing)
	slices.Sort(gone)
	if len(missing) > 0 {
		t.Errorf("a list with pages whose rows can tie. Add the id as the last sort key, in the direction of the main key:\n%s", strings.Join(missing, "\n"))
	}
	if len(gone) > 0 {
		t.Errorf("no longer in the code, take the line out of %s:\n%s", pagedOrderFile, strings.Join(gone, "\n"))
	}
}

const (
	valueMark     = "\x00" // a value put into the query while it runs
	statementMark = "\x01" // the end of a statement or the start of an assignment
	runTimeOrder  = "run time"
)

var (
	orderStart = regexp.MustCompile(`(?i)\bORDER\s+BY\b`)
	limitStart = regexp.MustCompile(`(?i)^LIMIT\b`)
	offsetNear = regexp.MustCompile(`(?i)^LIMIT[^)]{0,80}?\bOFFSET\b`)
	pagedText  = regexp.MustCompile(`(?i)\bOFFSET\b`)
	uniqueKey  = regexp.MustCompile(`(?i)(^|\.)id(\s+(ASC|DESC))?(\s+NULLS\s+(FIRST|LAST))?$`)
	spaces     = regexp.MustCompile(`\s+`)
)

// pagedOrders names the sort orders of the paged queries in a file whose last
// key is not the id, as "<function>\t<order>".
func pagedOrders(src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "src.go", src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		text := queryText(src[fset.Position(fn.Body.Pos()).Offset:fset.Position(fn.Body.End()).Offset])
		if !pagedText.MatchString(text) {
			continue
		}
		name := fn.Name.Name
		if fn.Recv != nil && len(fn.Recv.List) == 1 {
			name = strings.TrimPrefix(string(src[fset.Position(fn.Recv.List[0].Type.Pos()).Offset:fset.Position(fn.Recv.List[0].Type.End()).Offset]), "*") + "." + name
		}
		for _, at := range orderStart.FindAllStringIndex(text, -1) {
			if order, paged := orderAt(text[at[1]:]); paged && !uniqueKey.MatchString(lastKey(order)) {
				out = append(out, name+"\t"+order)
			}
		}
	}
	return out, nil
}

// queryText is the text of a function's string literals, with a mark where a
// value is put between two of them and where a statement ends.
func queryText(body []byte) string {
	fset := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fset.AddFile("", fset.Base(), len(body)), body, nil, 0)
	var b strings.Builder
	for {
		_, tok, lit := s.Scan()
		switch tok {
		case token.EOF:
			return b.String()
		case token.STRING:
			if v, err := strconv.Unquote(lit); err == nil {
				b.WriteString(v)
			}
		case token.IDENT:
			b.WriteString(valueMark)
		case token.SEMICOLON, token.ASSIGN, token.ADD_ASSIGN, token.DEFINE:
			b.WriteString(statementMark)
		}
	}
}

// orderAt reads the order that starts here, and whether it is the order of a
// page: not one inside brackets, nor one with a LIMIT and no OFFSET.
func orderAt(text string) (order string, paged bool) {
	depth, end := 0, len(text)
	paged = true
walk:
	for i := range len(text) {
		switch {
		case text[i] == '(':
			depth++
		case text[i] == ')':
			if depth--; depth < 0 {
				return "", false
			}
		case text[i:i+1] == statementMark:
			// The page may be put on in a later statement.
			end, paged = i, pagedText.MatchString(text[i:])
			break walk
		case depth == 0 && limitStart.MatchString(text[i:]):
			end, paged = i, offsetNear.MatchString(text[i:])
			break walk
		}
	}
	order = strings.Trim(spaces.ReplaceAllString(text[:end], " "), " "+valueMark)
	if key := lastKey(order); key == "" || strings.HasSuffix(key, ".") || strings.Contains(key, "%") || strings.Contains(key, valueMark) {
		return runTimeOrder, paged
	}
	return strings.ReplaceAll(order, valueMark, "..."), paged
}

// lastKey is the last sort key: what follows the last comma outside brackets.
func lastKey(order string) string {
	depth, from := 0, 0
	for i, c := range order {
		switch {
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			from = i + 1
		}
	}
	return strings.TrimSpace(order[from:])
}

func TestPagedOrders_Reads(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		"one literal":            {"q := `SELECT a FROM t ORDER BY at DESC LIMIT $1 OFFSET $2`", []string{"F\tat DESC"}},
		"the id last":            {"q := `SELECT a FROM t ORDER BY at DESC, t.id DESC LIMIT $1 OFFSET $2`", nil},
		"built in steps":         {"q := `SELECT a FROM t`\nq += ` ORDER BY at DESC`\nq += fmt.Sprintf(` LIMIT %d OFFSET %d`, n, o)", []string{"F\tat DESC"}},
		"an order in a variable": {"q := `SELECT a FROM t ORDER BY ` + order + ` LIMIT 1 OFFSET 2`", []string{"F\trun time"}},
		"a format value":         {"q := fmt.Sprintf(`SELECT a FROM t ORDER BY %s LIMIT 1 OFFSET 2`, order)", []string{"F\trun time"}},
		"a function with commas": {"q := `SELECT a FROM t ORDER BY COALESCE(x, id) LIMIT 1 OFFSET 2`", []string{"F\tCOALESCE(x, id)"}},
		"another query below":    {"q := `SELECT a FROM t ORDER BY id LIMIT 1 OFFSET 2`\nr := `SELECT b FROM u ORDER BY at`", nil},
		"no pages":               {"q := `SELECT a FROM t ORDER BY at DESC LIMIT 5`", nil},
		"an order in brackets":   {"q := `SELECT (SELECT b FROM u ORDER BY at) FROM t ORDER BY id LIMIT 1 OFFSET 2`", nil},
		"the default and a sort": {"o := ` ORDER BY at DESC`\nif s {\no = ` ORDER BY ` + s\n}\nq := o + ` LIMIT 1 OFFSET 2`", []string{"F\tat DESC", "F\trun time"}},
	} {
		got, err := pagedOrders([]byte("package p\nfunc F() {\n" + tc.body + "\n}\n"))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, %v; want %q", name, got, err, tc.want)
		}
	}
}
