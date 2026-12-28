package safetext

import (
	"slices"
	"strconv"
)

// MapKeys returns m with every key changed by key and every value by value,
// which is given the new key. No value is lost when keys become the same: a key
// that stays as it is keeps its name, the others get a number behind it.
func MapKeys(m map[string]any, key func(string) string, value func(key string, v any) any) map[string]any {
	out := make(map[string]any, len(m))
	var changed []string
	for k, v := range m {
		if key(k) == k {
			out[k] = value(k, v)
		} else {
			changed = append(changed, k)
		}
	}
	slices.Sort(changed)
	for _, k := range changed {
		base := key(k)
		name := base
		for n := 2; ; n++ {
			if _, taken := out[name]; !taken {
				break
			}
			name = base + " (" + strconv.Itoa(n) + ")"
		}
		out[name] = value(base, m[k])
	}
	return out
}
