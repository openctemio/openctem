package cirun

import (
	"fmt"
	"strings"
)

// Public error codes of an upload that failed for good. The runner prints
// them; uploadsNotStoredMessage says them in words.
const (
	UploadErrorUnreadable   = "unreadable"
	UploadErrorNotStorable  = "not_storable"
	UploadErrorTooLarge     = "too_large"
	UploadErrorOutOfScope   = "report_out_of_scope"
	UploadErrorRunEvaluated = "run_evaluated"
	UploadErrorVEXRefused   = "vex_not_accepted"
	UploadErrorMappingGone  = "mapping_unavailable"
)

// What the job reports of a capability whose upload the platform answered
// with an error of its own.
const (
	capabilityNotUploaded = "not_uploaded"
	uploadRefusedReason   = "error"
)

// uploadErrorText says why results were not stored and what to do. A code not
// listed here is a fault on the platform's side.
var uploadErrorText = map[string]string{
	UploadErrorUnreadable:   "the file is not in a format the platform can read; check which file the job uploads",
	UploadErrorTooLarge:     "the report is too large; scan fewer folders in one job",
	UploadErrorOutOfScope:   "the report names another repository than the one the job runs in",
	UploadErrorRunEvaluated: "they arrived after the result of this run was decided; run the pipeline again",
	UploadErrorVEXRefused:   "the platform does not accept VEX statements from this job",
	UploadErrorMappingGone:  "the import mapping the job names no longer exists",
}

const uploadErrorPlatform = "this is a fault of the platform, not of your code; run the pipeline again, and tell your administrator if it happens again"

// uploadsNotStoredMessage is the reason a person reads when results of the
// run were not stored: how many, why, and that nothing was judged.
func uploadsNotStoredMessage(n int, codes []string) string {
	what := "The results of one scan"
	if n > 1 {
		what = fmt.Sprintf("The results of %d scans", n)
	}
	var why []string
	seen := map[string]bool{}
	for _, c := range codes {
		text, ok := uploadErrorText[c]
		if !ok {
			text = uploadErrorPlatform
		}
		if !seen[text] {
			seen[text] = true
			why = append(why, text)
		}
	}
	if len(why) == 0 {
		why = []string{uploadErrorPlatform}
	}
	return fmt.Sprintf("%s could not be stored, so this run cannot be judged: %s.", what, strings.Join(why, "; "))
}
