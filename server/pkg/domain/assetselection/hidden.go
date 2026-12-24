package assetselection

import (
	"bytes"
	"encoding/json"
	"slices"
)

// HiddenKey marks a condition of a rule that is shown without its value,
// because the reader may not see the asset it names. A rule that carries it is
// a view, never a rule: Parse refuses it.
const HiddenKey = "value_hidden"

// namingFields are the fields whose value can name one asset.
var namingFields = []string{"name", "domain", "ip"}

// HideValues returns the stored rule as a reader may see it: a condition that
// can name an asset loses its whole value when keep refuses any of them, and
// says so with HiddenKey. Groups, operators and every other condition stay. It
// changes nothing it is given. A rule built in Go reads like a stored one; one
// that cannot be encoded is left out.
func HideValues(rule any, keep func(value string) bool) any {
	raw, err := json.Marshal(rule)
	if err != nil {
		return nil
	}
	return hide(decode(raw), keep)
}

// hide walks a decoded rule.
func hide(node any, keep func(string) bool) any {
	switch n := node.(type) {
	case map[string]any:
		if field, isLeaf := n["field"].(string); isLeaf {
			if slices.Contains(namingFields, field) && !keepAll(n["value"], keep) {
				delete(n, "value")
				n[HiddenKey] = true
			}
			return n
		}
		for k, v := range n {
			n[k] = hide(v, keep)
		}
	case []any:
		for i, v := range n {
			n[i] = hide(v, keep)
		}
	}
	return node
}

// HideValuesJSON is HideValues for an encoded rule.
func HideValuesJSON(rule json.RawMessage, keep func(value string) bool) json.RawMessage {
	if len(rule) == 0 {
		return rule
	}
	doc, ok := HideValues(rule, keep).(map[string]any)
	if !ok {
		return nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return out
}

// keepAll asks keep about every value: all of them, so a caller that collects
// the values sees each one.
func keepAll(value any, keep func(string) bool) bool {
	list, ok := value.([]any)
	if !ok {
		list = []any{value}
	}
	all := true
	for _, v := range list {
		switch v := v.(type) {
		case string:
			all = keep(v) && all
		case bool: // "has a value"
		default:
			all = false
		}
	}
	return all
}

func decode(raw []byte) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

// hasHidden reports whether a condition of rule was shown without its value.
func hasHidden(rule any) bool {
	switch n := rule.(type) {
	case map[string]any:
		if _, ok := n[HiddenKey]; ok {
			return true
		}
		for _, v := range n {
			if hasHidden(v) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(n, hasHidden)
	}
	return false
}
