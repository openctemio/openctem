package handler

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// How the answers write a number in say.

// figure writes n with its thousands apart: 3410 is "3,410".
func figure(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// statsSay is the one sentence of finding_stats: the open findings, the figure
// the list and the Findings page show, then what that figure leaves out.
func statsSay(out map[string]any) string {
	var say string
	o, counted := out[stateFilterOpen].(*vulnerability.OpenFigures)
	if counted {
		say = "Open findings " + figure(int64(o.Work))
		if o.Informational > 0 {
			say += ", plus " + figure(int64(o.Informational)) + " informational"
		}
		say += "."
		if o.Held > 0 {
			say += " " + figure(int64(o.Held)) + " held for a check."
		}
	} else {
		open, _ := out[stateFilterOpen].(int64)
		say = figure(open) + " open."
	}
	left, _ := out["left_out"].(map[string]int64)
	capped, _ := out["left_out_capped"].([]string)
	of := func(kind string) string {
		if slices.Contains(capped, kind) {
			return "more than " + figure(left[kind])
		}
		return figure(left[kind])
	}
	var parts []string
	if left["informational"] > 0 && !counted {
		parts = append(parts, of("informational")+" informational")
	}
	if left["compliance_checks"] > 0 {
		parts = append(parts, of("compliance_checks")+" from compliance checks")
	}
	if len(parts) > 0 {
		say += " Not counted: " + strings.Join(parts, ", ") + "."
	}
	return say
}

// sayWhereCut adds say to the answer of a paged list when it is not what the
// call asked for: fewer rows than the limit named, or a page past the end.
func sayWhereCut(args json.RawMessage, text []byte) []byte {
	var asked struct {
		Page  int `json:"page"`
		Limit int `json:"limit"`
	}
	var got map[string]json.RawMessage
	if json.Unmarshal(args, &asked) != nil || (asked.Page < 2 && asked.Limit < 1) ||
		json.Unmarshal(text, &got) != nil || got[fieldSay] != nil {
		return text
	}
	var page, limit, total int64
	if json.Unmarshal(got["page"], &page) != nil || json.Unmarshal(got["limit"], &limit) != nil ||
		json.Unmarshal(got[metaTotal], &total) != nil || page < 1 || limit < 1 || total < 1 {
		return text
	}
	of := figure(total)
	if bytes.Equal(got["total_capped"], []byte("true")) {
		of = "more than " + of
	}
	var say string
	switch before := (page - 1) * limit; {
	case before >= total:
		pages, are := (total+limit-1)/limit, " There are "
		word := " pages."
		if pages == 1 {
			are, word = " There is ", " page."
		}
		say = "Page " + figure(page) + " is past the end." + are + figure(pages) + word
	case int64(asked.Limit) > limit && total > limit:
		say = figure(limit) + " is the most in one answer; " + figure(min(limit, total-before)) + " of " + of + " are here."
	default:
		return text
	}
	got[fieldSay], _ = json.Marshal(say)
	out, err := json.Marshal(got)
	if err != nil {
		return text
	}
	return out
}
