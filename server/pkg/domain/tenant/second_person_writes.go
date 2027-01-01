package tenant

import "github.com/openctemio/openctem/server/pkg/domain/contentcatalog"

// SettingsSectionWrite is one compare-and-swap write of a settings section.
type SettingsSectionWrite struct {
	Section         string
	Expected        any
	ExpectedPresent bool
	Next            any
}

// ContentApprovalWrite replaces the content catalog approval option when it
// still is Expected.
type ContentApprovalWrite struct {
	Expected contentcatalog.Settings
	Next     contentcatalog.Settings
}
