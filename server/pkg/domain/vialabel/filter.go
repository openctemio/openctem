package vialabel

import (
	"errors"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// FilterAny is the filter value for "any AI agent".
const FilterAny = "any"

// ParseFilter checks the value of a via filter: empty (no filter), "any"
// (any AI agent, not API keys), or the id of a label, which stands for every
// label of the same agent or key: other names it had, other people it acted
// for.
func ParseFilter(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == FilterAny {
		return v, nil
	}
	id, err := shared.IDFromString(v)
	if err != nil {
		return "", fmt.Errorf("%w: via must be any or the id of a label", shared.ErrValidation)
	}
	return id.String(), nil
}

// FilterDoc describes the filter in a list's documented parameters.
const FilterDoc = "AI agent (any: any AI agent; a label id: that AI agent or API key)"

// NormalizeFilter is ParseFilter for a list field: a value is required, and
// the reason does not quote it.
func NormalizeFilter(v string) (string, error) {
	p, err := ParseFilter(v)
	if err != nil || p == "" {
		return "", errors.New("must be any or the id of a label")
	}
	return p, nil
}

// FilterSQL is a subquery of the label ids a parsed filter value selects.
// tenantExpr and valueExpr are SQL expressions (a bound placeholder); they
// must never carry caller text. An id of another organization selects none.
func FilterSQL(tenantExpr, valueExpr string) string {
	return fmt.Sprintf(`SELECT vfl.id FROM via_labels vfl WHERE vfl.tenant_id = %[1]s AND (
		(%[2]s::text = '`+FilterAny+`' AND vfl.kind <> '`+string(KindAPIKey)+`')
		OR (vfl.kind, vfl.ref) IN (SELECT vfg.kind, vfg.ref FROM via_labels vfg WHERE vfg.tenant_id = %[1]s AND vfg.id::text = %[2]s::text))`,
		tenantExpr, valueExpr)
}

// MatchSQL is the condition "the row's label column is one the filter
// selects".
func MatchSQL(column, tenantExpr, valueExpr string) string {
	return column + " = ANY(ARRAY(" + FilterSQL(tenantExpr, valueExpr) + "))"
}
