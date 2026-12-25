package routes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// otherNameWorld adds, for each way an asset has another name, an asset the
// limited member sees and one that has its name besides its own. Whether they
// see the second one is up to hidden.
func otherNameWorld(t *testing.T, hidden bool) (w *reachWorld, patterns map[string]string) {
	t.Helper()
	w, _ = newApprovalWorld(t)
	add := func(name, props string, seen bool) string {
		id := w.insert(`INSERT INTO assets (tenant_id, name, asset_type, status, properties)
			VALUES ($1, $2, 'subdomain', 'active', $3::jsonb) RETURNING id`, w.org, name, props)
		if seen {
			w.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
				VALUES ($1, $2, $3, 'secondary')`, w.limited.id, w.org, id)
		}
		return id
	}
	patterns = map[string]string{}
	for _, kind := range []string{"former", "merged", "recorded"} {
		p := kind + ".reach.example"
		patterns[kind] = p
		add(p, `{}`, true)
		props := `{}`
		if kind == "recorded" {
			props = fmt.Sprintf(`{"hostname":%q}`, p)
		}
		id := add("second-"+p, props, !hidden)
		switch kind {
		case "former":
			w.exec(`INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
				VALUES ($1, $2, 'renamed', 'name', $3, $4, 'manual')`, w.org, id, p, "second-"+p)
		case "merged":
			w.exec(`INSERT INTO asset_aliases (tenant_id, alias_id, asset_id, alias_name, snapshot)
				VALUES ($1, gen_random_uuid(), $2, $3, '{}')`, w.org, id, p)
		}
	}
	return w, patterns
}

// An exclusion also leaves out an asset that has the name besides its own, so
// a member who does not see that asset cannot change the exclusion. A target
// does not cover it, and is changed as before.
func TestScopeExclusionChange_HiddenAssetWithAnotherName_DB(t *testing.T) {
	w, patterns := otherNameWorld(t, true)
	for kind, p := range patterns {
		for _, c := range exclusionCalls() {
			t.Run(kind+"/exclusion/"+c.name, func(t *testing.T) {
				defer w.clear()
				id := w.exclusion("domain", p, c.status)
				w.refused(t, w.limited, c, "scope_exclusions", id)
				if _, body := w.send(w.limited, c, id); strings.Contains(body, "second-") {
					t.Errorf("the answer names the asset: %s", body)
				}
			})
		}
		t.Run(kind+"/full access lifts it", func(t *testing.T) {
			defer w.clear()
			w.expect(w.full, http.MethodPost, exclusionsPath+"/"+w.exclusion("domain", p, "active")+"/deactivate", "", http.StatusOK)
		})
		t.Run(kind+"/target", func(t *testing.T) {
			defer w.clear()
			w.expect(w.limited, http.MethodPost, targetsPath+"/"+w.target("domain", p, "active")+"/deactivate", "", http.StatusOK)
		})
		t.Run(kind+"/lists", func(t *testing.T) {
			defer w.clear()
			w.exclusion("domain", p, "active")
			w.target("domain", p, "active")
			for path, want := range map[string]string{exclusionsPath: "none", targetsPath: "all"} {
				if got := w.onlyAccess(t, path); got != want {
					t.Errorf("%s: change_access %q, want %q", path, got, want)
				}
			}
		})
		t.Run(kind+"/one that closes findings waits", func(t *testing.T) {
			defer w.clear()
			item := fmt.Sprintf(`"exclusion_type":"domain","pattern":%q`, p)
			var preview struct {
				Items []struct {
					Waits      bool `json:"closing_waits"`
					OtherNames int  `json:"other_names"`
				} `json:"items"`
			}
			w.answer(t, w.limited, http.MethodPost, exclusionsPath+"/bulk/preview", `{"items":[{`+item+`}]}`, &preview)
			if len(preview.Items) != 1 || !preview.Items[0].Waits || preview.Items[0].OtherNames != 0 {
				t.Fatalf("preview = %+v; want waiting, and no count of what they do not see", preview.Items)
			}
			var a exclusionAnswer
			w.answer(t, w.limited, http.MethodPost, exclusionsPath, `{`+item+`,"kind":"not_ours","reason":"sold"}`, &a)
			if !a.NeedsFullAccess || a.InEffect || a.Status != "pending" {
				t.Fatalf("answer = %+v; want waiting", a)
			}
		})
	}
}

// A member who also sees the second asset changes the exclusion as before.
func TestScopeExclusionChange_SeenAssetWithAnotherName_DB(t *testing.T) {
	w, patterns := otherNameWorld(t, false)
	for kind, p := range patterns {
		t.Run(kind, func(t *testing.T) {
			defer w.clear()
			id := w.exclusion("domain", p, "active")
			if got := w.onlyAccess(t, exclusionsPath); got != "all" {
				t.Errorf("change_access %q, want all", got)
			}
			w.expect(w.limited, http.MethodPost, exclusionsPath+"/"+id+"/deactivate", "", http.StatusOK)
		})
	}
}

// onlyAccess is what the limited member may do to the only entry of a list.
func (w *reachWorld) onlyAccess(t *testing.T, path string) string {
	t.Helper()
	var res struct {
		Data []struct {
			Access string `json:"change_access"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(w.expect(w.limited, http.MethodGet, path, "", http.StatusOK)), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Data) != 1 {
		t.Fatalf("%d entries, want 1", len(res.Data))
	}
	return res.Data[0].Access
}
