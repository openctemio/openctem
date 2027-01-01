package handler

import (
	"slices"
	"strings"
)

// How the tools from before find_tools are found: whether they left the list,
// and the words people use for their job, in English and Vietnamese. A new
// tool says both itself (mcpTool.Found, mcpTool.Find).

type toolWords struct {
	found bool
	find  []string
}

// earlierTools has a line for each: listed or found, the name, the words.
var earlierTools = readToolWords(`
listed list_findings: findings, vulnerabilities of a host, phát hiện, lỗ hổng
listed get_finding: one finding, details of a finding, chi tiết phát hiện
listed finding_stats: count findings, how many, bao nhiêu, đếm phát hiện, thống kê
listed search_assets: assets, host, server, ip address, tài sản, máy chủ
listed get_asset: one asset, owner of a server, chủ tài sản, chi tiết tài sản
listed my_work: my work, waiting for me, today, việc của tôi, hôm nay, chờ tôi
listed list_tasks: fix tasks, remediation tasks, task khắc phục, danh sách task, việc khắc phục
listed get_status: status of a request, was it approved, did the re-check pass, result of a retest, kiểm tra lại xong chưa, yêu cầu đến đâu, đã duyệt chưa
listed add_finding_comment: comment, write a note, bình luận, ghi chú
listed propose_finding_status: false positive, accept the risk, exception, báo sai, chấp nhận rủi ro, ngoại lệ
listed report_fix: it is fixed, fixed in commit, đã sửa, đã fix, báo đã khắc phục
listed get_guide: guide, how to, hướng dẫn
listed about_connection: which organization, who am i, tổ chức nào, đang kết nối
found get_task: one task, findings of a task, open a task, mở task, chi tiết task
found withdraw_request: withdraw my request, take back a request, cancel request, rút yêu cầu, hủy yêu cầu
found list_assets: riskiest assets, tài sản rủi ro nhất
found list_active_cves: cve, exploited vulnerabilities, kev, cve đang bị khai thác, lỗ hổng nguy hiểm
found explain_finding_priority: why this priority, explain priority, vì sao ưu tiên, giải thích ưu tiên
found list_finding_transitions: possible status, next status, chuyển trạng thái, trạng thái có thể, chuyển sang trạng thái nào
found list_remediation_groups: one fix solves many, group by solution, một bản vá sửa được nhiều, nhóm theo cách sửa
found get_exposure_chains: attack path, attack chain, đường tấn công, chuỗi tấn công
found compliance_posture: compliance, framework, iso 27001, tuân thủ, tiêu chuẩn
found check_scope: may i test, in scope, allowed target, trong phạm vi, được phép kiểm thử
found list_campaigns: pentest campaigns, chiến dịch pentest
found get_campaign: one pentest campaign, rules of engagement, chi tiết chiến dịch, quy tắc kiểm thử
found list_campaign_findings: pentest findings, findings of a campaign, phát hiện pentest, phát hiện của chiến dịch
found get_pentest_finding: one pentest finding, chi tiết phát hiện pentest
found list_retests: pentest retests, retest results, kết quả kiểm tra lại, retest của chiến dịch
found list_finding_templates: finding templates, mẫu phát hiện
found campaign_report_stats: figures for the pentest report, số liệu báo cáo pentest
found draft_pentest_finding: write a pentest finding, draft, viết phát hiện pentest, bản nháp
`)

func readToolWords(table string) map[string]toolWords {
	out := map[string]toolWords{}
	for line := range strings.Lines(strings.TrimSpace(table)) {
		head, words, _ := strings.Cut(strings.TrimSpace(line), ": ")
		place, name, _ := strings.Cut(head, " ")
		out[name] = toolWords{found: place == "found", find: strings.Split(words, ", ")}
	}
	return out
}

// inList reports whether the tool stands in the tool list.
func (t *mcpTool) inList() bool { return !t.Found && !earlierTools[t.Name].found }

// jobWords are the words the tool is found by.
func (t *mcpTool) jobWords() []string { return slices.Concat(earlierTools[t.Name].find, t.Find) }
