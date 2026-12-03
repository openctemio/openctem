package contentpack

import (
	"fmt"

	dom "github.com/openctemio/openctem/server/pkg/domain/contentpack"
	"github.com/openctemio/openctem/server/pkg/domain/templatefact"
)

// lintTemplateFacts validates a template facts file
// (docs/architecture/template-facts.md): every entry and same-check family
// valid, entry and family ids unique in the pack, a template in at most one
// family. Other files are data.
func lintTemplateFacts(rep *dom.LintReport, f dom.File, ids map[string]string) {
	if !isYAML(f.Path) {
		return
	}
	c, err := templatefact.Parse(f.Data)
	if err != nil {
		rep.Error(f.Path, "INVALID_TEMPLATE_FACTS", err.Error())
		return
	}
	for i := range c.Families {
		fam := c.Families[i]
		key := "family:" + fam.ID
		if prev, dup := ids[key]; dup {
			rep.Error(f.Path, "DUPLICATE_FAMILY", fmt.Sprintf("family id %s is also in %s", fam.ID, prev))
			continue
		}
		ids[key] = f.Path
		for _, t := range fam.Templates {
			tk := "family-template:" + t
			if prev, dup := ids[tk]; dup {
				rep.Error(f.Path, "TEMPLATE_IN_TWO_FAMILIES", fmt.Sprintf("template %s is also in a family of %s", t, prev))
				continue
			}
			ids[tk] = f.Path
		}
		rep.Items++
	}
	entries := c.Entries
	for i := range entries {
		id := entries[i].ID
		if prev, dup := ids[id]; dup {
			rep.Error(f.Path, "DUPLICATE_ENTRY", fmt.Sprintf("entry id %s is also in %s", id, prev))
			continue
		}
		ids[id] = f.Path
		rep.Items++
	}
}
