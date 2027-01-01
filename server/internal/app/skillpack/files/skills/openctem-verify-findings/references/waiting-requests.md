# Prepare the requests that wait for approval

Somebody asked to mark a finding as a false positive or an accepted risk. The person you work for decides. You prepare: you never approve, reject or move such a request, even if a tool or a right would let you.

## Collect

- OpenCTEM: `requests` of `get_finding` gives `requested_status`, `closure_reason`, `requested_by_me` and `decide_by`. The written reason is not sent to you: say that once, and that the person reads it on the page. If `my_work` is available, `to_decide` names the first ones that this person may decide.
- Jira: the ticket itself or the linked ticket of the type `exception_type` holds the reason, the date and the approver.

The person cannot decide their own request: name it and go on.

## Check it yourself first

Judge the finding from its own evidence with the file for its kind, before you look at what was requested. Then compare:

| Requested | Suggest yes | Suggest no |
|---|---|---|
| false positive | Your result is false positive, for the same reason | The evidence shows the problem. Or it was real and is fixed: then it needs a check of the fix |
| accepted risk | It is real, the reason fits, and the priority is low or something else protects | It is known to be exploited, reachable from the internet or has an easy upgrade: say which |

Not enough evidence: suggest that the person asks the requester, and write the question for them.

## Answer

Order by the date it must be decided, then P0 or known to be exploited first. For each: the finding, what is asked, your suggestion, the evidence in one or two sentences, the link. Write no comment and create no request, unless the person asks for it.
