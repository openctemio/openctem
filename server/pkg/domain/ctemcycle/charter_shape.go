package ctemcycle

import "encoding/json"

// The charter is stored as a JSON object. The keys below have a shape the
// console and the close-time evaluation rely on; any other key is kept as
// sent.
var (
	charterTextKeys = []string{"risk_appetite", "escalation_path", "timeline", "scope_refinement_notes"}
	charterListKeys = []string{"business_priorities", "in_scope_services", "objectives", "threat_scenarios"}
	// charterRowKeys are lists of objects with text fields. The first field
	// takes the text of an old entry stored as plain text.
	charterRowKeys = []struct {
		key    string
		fields []string
	}{
		{"exclusions", []string{"item", "reason"}},
		{"success_criteria", []string{"name", "metric", "target"}},
	}
	charterRoleFields = []string{"sponsor", "operator", "engineering_partner"}
)

// InvalidCharterField returns the first charter field whose value has the
// wrong shape, or "" when the charter can be stored. An absent or null field
// is fine; a null inside a list is not.
func InvalidCharterField(c map[string]any) string {
	for _, k := range charterTextKeys {
		if !textOrNull(c[k]) {
			return k
		}
	}
	for _, k := range charterListKeys {
		list, ok := listOrNull(c[k])
		if !ok {
			return k
		}
		for _, v := range list {
			if _, isText := v.(string); !isText {
				return k
			}
		}
	}
	for _, rows := range charterRowKeys {
		list, ok := listOrNull(c[rows.key])
		if !ok {
			return rows.key
		}
		for _, v := range list {
			row, isObject := v.(map[string]any)
			if !isObject {
				return rows.key
			}
			for _, f := range rows.fields {
				if !textOrNull(row[f]) {
					return rows.key + "." + f
				}
			}
		}
	}
	if v := c["roles"]; v != nil {
		roles, isObject := v.(map[string]any)
		if !isObject {
			return "roles"
		}
		for _, f := range charterRoleFields {
			if !textOrNull(roles[f]) {
				return "roles." + f
			}
		}
	}
	return ""
}

// ReadableCharter returns a stored charter in the shape the console renders.
// Rows written before writes were checked may hold other shapes: a value that
// is not text is shown as its JSON text, a single value where a list belongs
// becomes a list of one, and null list entries are left out. The stored row is
// not changed. A "roles" value that is not an object has no field to go in and
// is left out of the result.
func ReadableCharter(c map[string]any) map[string]any {
	for _, k := range charterTextKeys {
		if c[k] != nil {
			c[k] = asText(c[k])
		}
	}
	for _, k := range charterListKeys {
		if c[k] == nil {
			continue
		}
		out := []any{}
		for _, v := range asList(c[k]) {
			if v != nil {
				out = append(out, asText(v))
			}
		}
		c[k] = out
	}
	for _, rows := range charterRowKeys {
		if c[rows.key] == nil {
			continue
		}
		out := []any{}
		for _, v := range asList(c[rows.key]) {
			if v == nil {
				continue
			}
			row, isObject := v.(map[string]any)
			if !isObject {
				row = map[string]any{rows.fields[0]: asText(v)}
				for _, f := range rows.fields[1:] {
					if rows.key == "exclusions" {
						row[f] = ""
					}
				}
			}
			for _, f := range rows.fields {
				if row[f] != nil {
					row[f] = asText(row[f])
				}
			}
			out = append(out, row)
		}
		c[rows.key] = out
	}
	if v := c["roles"]; v != nil {
		roles, isObject := v.(map[string]any)
		if !isObject {
			delete(c, "roles")
			return c
		}
		for _, f := range charterRoleFields {
			if roles[f] != nil {
				roles[f] = asText(roles[f])
			}
		}
	}
	return c
}

func textOrNull(v any) bool {
	_, ok := v.(string)
	return ok || v == nil
}

func listOrNull(v any) ([]any, bool) {
	list, ok := v.([]any)
	return list, ok || v == nil
}

func asList(v any) []any {
	if list, ok := v.([]any); ok {
		return list
	}
	return []any{v}
}

func asText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
