package handler

import (
	"slices"
	"strconv"
	"strings"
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
	open, _ := out[stateFilterOpen].(int64)
	say := figure(open) + " open."
	left, _ := out["left_out"].(map[string]int64)
	capped, _ := out["left_out_capped"].([]string)
	of := func(kind string) string {
		if slices.Contains(capped, kind) {
			return "more than " + figure(left[kind])
		}
		return figure(left[kind])
	}
	var parts []string
	if left["informational"] > 0 {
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
