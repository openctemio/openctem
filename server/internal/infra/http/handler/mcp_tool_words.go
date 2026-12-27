package handler

import "slices"

// How the tools from before find_tools are found: whether they left the list,
// and the words people use for their job, in English and Vietnamese. A new
// tool says both itself (mcpTool.Found, mcpTool.Find).

type toolWords struct {
	found bool
	find  []string
}

var earlierTools = map[string]toolWords{ //nolint:gochecknoglobals // fixed table
	"list_findings":            {find: []string{"findings", "vulnerabilities of a host", "phát hiện", "lỗ hổng"}},
	"get_finding":              {find: []string{"one finding", "details of a finding", "chi tiết phát hiện"}},
	"finding_stats":            {find: []string{"count findings", "how many", "bao nhiêu", "đếm phát hiện", "thống kê"}},
	"search_assets":            {find: []string{"assets", "host", "server", "ip address", "tài sản", "máy chủ"}},
	"get_asset":                {find: []string{"one asset", "owner of a server", "chủ tài sản", "chi tiết tài sản"}},
	"my_work":                  {find: []string{"my work", "waiting for me", "today", "việc của tôi", "hôm nay", "chờ tôi"}},
	"list_tasks":               {find: []string{"fix tasks", "remediation tasks", "task khắc phục", "danh sách task", "việc khắc phục"}},
	"get_status":               {find: []string{"status of a request", "was it approved", "yêu cầu đến đâu", "đã duyệt chưa"}},
	"add_finding_comment":      {find: []string{"comment", "write a note", "bình luận", "ghi chú"}},
	"propose_finding_status":   {find: []string{"false positive", "accept the risk", "exception", "báo sai", "chấp nhận rủi ro", "ngoại lệ"}},
	"report_fix":               {find: []string{"it is fixed", "fixed in commit", "đã sửa", "đã fix", "báo đã khắc phục"}},
	"get_guide":                {find: []string{"guide", "how to", "hướng dẫn"}},
	"about_connection":         {find: []string{"which organization", "who am i", "tổ chức nào", "đang kết nối"}},
	"get_task":                 {found: true, find: []string{"one task", "findings of a task", "open a task", "mở task", "chi tiết task"}},
	"withdraw_request":         {found: true, find: []string{"withdraw my request", "take back a request", "cancel request", "rút yêu cầu", "hủy yêu cầu"}},
	"list_assets":              {found: true, find: []string{"riskiest assets", "tài sản rủi ro nhất"}},
	"list_active_cves":         {found: true, find: []string{"cve", "exploited vulnerabilities", "kev", "cve đang bị khai thác", "lỗ hổng nguy hiểm"}},
	"explain_finding_priority": {found: true, find: []string{"why this priority", "explain priority", "vì sao ưu tiên", "giải thích ưu tiên"}},
	"list_finding_transitions": {found: true, find: []string{"possible status", "next status", "chuyển trạng thái", "trạng thái có thể"}},
	"list_remediation_groups":  {found: true, find: []string{"one fix solves many", "group by solution", "một bản vá sửa được nhiều", "nhóm theo cách sửa"}},
	"get_exposure_chains":      {found: true, find: []string{"attack path", "attack chain", "đường tấn công", "chuỗi tấn công"}},
	"compliance_posture":       {found: true, find: []string{"compliance", "framework", "iso 27001", "tuân thủ", "tiêu chuẩn"}},
	"check_scope":              {found: true, find: []string{"may i test", "in scope", "allowed target", "trong phạm vi", "được phép kiểm thử"}},
	"list_campaigns":           {found: true, find: []string{"pentest campaigns", "chiến dịch pentest"}},
	"get_campaign":             {found: true, find: []string{"one pentest campaign", "rules of engagement", "chi tiết chiến dịch", "quy tắc kiểm thử"}},
	"list_campaign_findings":   {found: true, find: []string{"pentest findings", "findings of a campaign", "phát hiện pentest", "phát hiện của chiến dịch"}},
	"get_pentest_finding":      {found: true, find: []string{"one pentest finding", "chi tiết phát hiện pentest"}},
	"list_retests":             {found: true, find: []string{"pentest retests", "retest results", "kết quả kiểm tra lại", "retest của chiến dịch"}},
	"list_finding_templates":   {found: true, find: []string{"finding templates", "mẫu phát hiện"}},
	"campaign_report_stats":    {found: true, find: []string{"figures for the pentest report", "số liệu báo cáo pentest"}},
	"draft_pentest_finding":    {found: true, find: []string{"write a pentest finding", "draft", "viết phát hiện pentest", "bản nháp"}},
}

// inList reports whether the tool stands in the tool list.
func (t *mcpTool) inList() bool { return !t.Found && !earlierTools[t.Name].found }

// jobWords are the words the tool is found by.
func (t *mcpTool) jobWords() []string { return slices.Concat(earlierTools[t.Name].find, t.Find) }
