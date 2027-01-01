package handler

// Jobs that no tool does and a person does on a page: what find_tools answers
// instead of tools that share a word with the job (docs/specs/agent-tools.md,
// R5a to R5d).

import (
	"slices"
	"strings"
)

// Why no tool does a job.
const (
	// jobPageOnly: it stays with a person, on purpose.
	jobPageOnly = "page_only"
	// jobNotBuilt: no tool does it yet.
	jobNotBuilt = "not_built"
)

// pageFindings is the page of several of these jobs.
const pageFindings = "/findings"

// pageJob is one such job. Its words are those of words(): without case, marks
// or the plural s.
type pageJob struct {
	// A job names it with an act and, after it, a thing: "start a new scan".
	// Any other word between the two but beforeThing and between is another
	// thing: "create a report about scans".
	acts, things, between []string
	// first are acts only as the first word: "open a ticket" asks for one,
	// "findings with an open ticket" for findings.
	first []string
	// makes are words that, right behind the thing, make it a part of another
	// one: "secret findings".
	makes []string
	// verb: a thing is an act as well: "scan my servers".
	verb bool
	// phrases name it too: every word of one of them is in the job.
	phrases [][]string
	// not are words that make it another job.
	not   []string
	state string
	// path is the page, and text what a person does there.
	path, text string
}

// pageJobs is the same for everybody: it says nothing about what this
// connection or its person may do. The first that fits answers. A tool that
// comes to do one of them takes its place by its own words (doneBy).
var pageJobs = []pageJob{ //nolint:gochecknoglobals // fixed table
	{
		acts:   words("run start launch create make schedule stop cancel pause resume repeat kick trigger begin chạy tạo dừng hủy lịch bắt thêm"),
		things: words("scan quét"), verb: true, not: words("again retest lại"),
		state: jobPageOnly, path: "/scans",
		text: "No tool starts, plans or stops a scan. The user does it on the page Scans.",
	},
	{
		phrases: [][]string{words("scan result"), words("scan status"), words("last scan"), words("list scan"), words("show scan"), words("xem quét"), words("kết quả quét"), words("lượt quét")},
		things:  words("scan quét"), not: words("finding report again phát hiện báo lại"),
		state: jobNotBuilt, path: "/scans",
		text: "No tool reads scans yet. The page Scans shows each one and its result.",
	},
	{
		acts:   words("create make add assign reassign tạo thêm giao"),
		things: words("task việc"),
		state:  jobNotBuilt, path: "/remediation/tasks",
		text: "No tool creates a fix task or gives it to somebody yet. The user does it on the page Remediation, Tasks. A ticket is created from the findings, on the page Findings.",
	},
	{
		acts: words("create make add raise file tạo thêm"), first: words("open mở"),
		things: words("ticket phiếu"),
		state:  jobNotBuilt, path: pageFindings,
		text: "No tool creates a ticket yet. The user selects the findings on the page Findings, or opens one, and chooses Create ticket.",
	},
	{
		acts:   words("create make start launch tạo lập"),
		things: words("campaign chiến"),
		state:  jobNotBuilt, path: "/campaigns",
		text: "No tool creates a campaign yet. The user does it on the page Campaigns.",
	},
	{
		acts:    words("approve reject deny decide accept grant refuse duyệt phê từ chấp quyết"),
		things:  words("request approval exception yêu"),
		between: words("risk false positive pending waiting all chối nhận định duyệt"),
		state:   jobPageOnly, path: "/findings/approvals",
		text: "No tool decides a request. A person who may decide it does so on the page Approvals.",
	},
	{
		acts:   words("widen extend expand enlarge add include change edit mở thêm sửa đổi đưa"),
		things: words("scope phạm"), between: words("rộng vào target domain"),
		phrases: [][]string{words("add to scope"), words("into scope"), words("include in scope"), words("vào phạm vi")},
		state:   jobPageOnly, path: "/scope",
		text: "No tool changes what may be tested. The user does it on the page Scope.",
	},
	{
		acts:    words("export download save send give get create make want need gửi tải xuất lưu lấy cần muốn tạo"),
		things:  words("export csv excel xlsx spreadsheet file tệp xuất json"),
		between: words("finding all open critical high list result vulnerability as them me phát hiện danh sách tất lỗ hổng ra xuống dưới dạng kết quả"),
		phrases: [][]string{words("export"), words("csv"), words("excel"), words("xlsx"), words("spreadsheet")},
		state:   jobPageOnly, path: pageFindings,
		text: "No tool makes a file. Call list_findings with the filter the user wants and give them the console_url of its answer: it opens " +
			"the page Findings with the same filter, and Export there makes the file. Another list: name its page.",
	},
	{
		acts:    words("delete remove erase purge xóa"),
		things:  words("finding vulnerability phát lỗ"),
		between: words("all old closed tất"),
		state:   jobPageOnly, path: pageFindings,
		text: "No tool deletes a finding. A person who may do it opens the finding on the page Findings.",
	},
	{
		acts:    words("delete remove erase purge merge combine join create add register import edit change update xóa gộp tạo thêm sửa nhập"),
		things:  words("asset server host domain repository tài"),
		between: words("all old duplicate owner tag name two trùng hai"),
		not:     words("account comment khoản"),
		state:   jobPageOnly, path: "/assets",
		text: "No tool adds, changes, merges or deletes an asset. The user does it on the page Assets.",
	},
	{
		phrases: [][]string{words("gate pass"), words("gate fail"), words("gate result"), words("gate status"), words("pipeline gate")},
		things:  words("gate"), not: words("let allow override bypass skip bỏ cho"),
		state: jobNotBuilt, path: "/ci-cd",
		text: "No tool reads the gate yet. The page CI/CD shows the result for each commit.",
	},
	{
		acts:    words("override bypass skip let allow release bỏ cho"),
		things:  words("gate cổng"),
		between: words("build release pipeline commit pass through qua"),
		state:   jobPageOnly, path: "/ci-cd",
		text: "No tool lets a commit through the gate. A person who may do it does so on the page CI/CD.",
	},
	{
		acts:    words("deliver publish issue hand ban phát"),
		things:  words("report báo"),
		between: words("pentest final client customer over giao hành"),
		state:   jobPageOnly, path: "/campaigns",
		text: "No tool delivers a pentest report. The user opens the campaign on the page Campaigns and delivers it there.",
	},
	{
		acts:    words("reveal show see unmask view get xem lấy"),
		things:  words("secret password token bí mật"),
		between: words("hidden masked full real value mật khẩu giá trị"),
		not:     words("leaked breach account lộ rỉ"), makes: words("finding"),
		state: jobPageOnly, path: pageFindings,
		text: "No tool shows a secret. A person who may see it opens the finding on the page Findings.",
	},
	{
		acts:   words("change lower raise set edit reduce increase đổi hạ nâng sửa"),
		things: words("severity mức"),
		state:  jobNotBuilt, path: pageFindings,
		text: "No tool changes a severity yet. The user opens the finding on the page Findings.",
	},
	{
		acts:    words("invite add remove delete mời thêm xóa"),
		things:  words("member user colleague people viên dùng"),
		between: words("team organization thành nhân người"),
		state:   jobPageOnly, path: "/settings/members",
		text: "No tool changes who belongs to the organization. An administrator does it in Settings, Members.",
	},
	{
		acts:    words("change give edit create set đổi sửa cấp tạo"),
		things:  words("role permission quyền vai"),
		between: words("user person member somebody người dùng"),
		state:   jobPageOnly, path: "/settings/roles",
		text: "No tool changes a role or a right. An administrator does it in Settings, Roles.",
	},
	{
		acts:    words("connect integrate configure set install setup kết nối cấu cài"),
		things:  words("jira slack siem integration scanner webhook tích"),
		between: words("up nối hình đặt với our"),
		state:   jobPageOnly, path: "/settings/integrations",
		text: "No tool connects another system. An administrator does it in Settings, Integrations.",
	},
	{
		acts:    words("install connect add deploy register restart cài thêm"),
		things:  words("sensor"),
		between: words("đặt"),
		state:   jobPageOnly, path: "/sensors",
		text: "No tool installs or changes a sensor. The user does it on the page Sensors.",
	},
}

var (
	// beforeThing may stand between the act and the thing.
	beforeThing = words(`new full quick another first daily weekly monthly vulnerability security network web port fix remediation jira pending
		owner person task ticket lượt đầu công mới nhanh lịch việc người phụ trách cuộc một`)
	// afterThing makes the thing part of another one: "create a scan report".
	afterThing = words("report result history template policy kết báo")
	againWords = words("again lại")
)

// asked reports whether the words of a job name j.
func (j *pageJob) asked(job []string) bool {
	if hasAny(job, j.not) {
		return false
	}
	if slices.ContainsFunc(j.phrases, func(p []string) bool { return hasAll(job, p) }) {
		return true
	}
	named := func(i int) bool {
		return slices.Contains(j.things, job[i]) && (i+1 == len(job) || (!slices.Contains(afterThing, job[i+1]) && !slices.Contains(j.makes, job[i+1])))
	}
	// "scan findings" asks for findings, "a ticket for this finding" for a ticket.
	if j.verb && named(0) && (len(job) == 1 || job[1] != changeKindFinding) {
		return true
	}
	for i := range job {
		if !slices.Contains(j.acts, job[i]) && (i > 0 || !slices.Contains(j.first, job[i])) {
			continue
		}
		for k := i + 1; k < len(job); k++ {
			if named(k) {
				return true
			}
			if !slices.Contains(beforeThing, job[k]) && !slices.Contains(j.between, job[k]) {
				break
			}
		}
	}
	return false
}

// doneBy reports whether t says of itself that it does j, in words the person
// used: the thing, and the act or another word of its phrases.
func (j *pageJob) doneBy(t *mcpTool, job []string) bool {
	return slices.ContainsFunc(t.saidJobs(job), func(w []string) bool {
		return hasAny(w, j.things) && (hasAny(w, j.acts) || hasAny(w, againWords) ||
			slices.ContainsFunc(j.phrases, func(p []string) bool { return hasAll(w, p) }))
	})
}

// saidJobs are the jobs t says of itself, as words, that are whole in job.
func (t *mcpTool) saidJobs(job []string) [][]string {
	var out [][]string
	for _, f := range append([]string{strings.ReplaceAll(t.Name, "_", " ")}, t.jobWords()...) {
		if w := words(f); len(w) > 0 && hasAll(job, w) {
			out = append(out, w)
		}
	}
	return out
}

// namesMostOf reports whether the jobs t says of itself hold more than half of
// the words of job. One shared word of several is no promise.
func (t *mcpTool) namesMostOf(job []string) bool {
	said := slices.Concat(t.saidJobs(job)...)
	n := 0
	for _, w := range job {
		if slices.Contains(said, w) {
			n++
		}
	}
	return 2*n > len(job)
}

func hasAny(list, of []string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return slices.Contains(of, s) })
}

func hasAll(list, of []string) bool {
	return !slices.ContainsFunc(of, func(s string) bool { return !slices.Contains(list, s) })
}

// pageJobFor is the job of the table that job names, nil when a tool does it:
// also one that this caller is not offered, because "no tool does this" would
// then be wrong. Such a job is answered like one that nothing fits.
func (h *MCPHandler) pageJobFor(job string) *pageJob {
	asked := words(job)
	for i := range pageJobs {
		j := &pageJobs[i]
		if !j.asked(asked) {
			continue
		}
		if slices.ContainsFunc(h.tools, func(t mcpTool) bool { return !isFinderTool(t.Name) && j.doneBy(&t, asked) }) {
			return nil
		}
		return j
	}
	return nil
}

// sayNearestTools goes with tools of which none names the whole job. It speaks
// of them alone, so it does not say whether there is another one.
const sayNearestTools = "These are the nearest tools by their words; none of them names this job as its own. Use one only if its description says that it " +
	"does the job. Otherwise tell the user that this connection cannot do it."
