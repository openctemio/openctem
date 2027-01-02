# A setting of infrastructure or cloud

For infrastructure code, cloud settings and failed compliance checks.

## Collect

- The resource, what the rule expects, what was found.
- What the asset is for, who owns it, whether it is in use.
- What the organization says about it, for example about public storage or encryption keys.
- For infrastructure code, in the repository as `repository.md` says: the value after modules, variables and defaults. The value in one file can be set again in another.

Do not change or query a cloud account to find out, unless the person asked for exactly that and gave you the access.

## Decide

| Result | Evidence it needs |
|---|---|
| real | The recorded value is the bad one, on this resource, and it is in use |
| false positive, `detection_error` | The value that counts is the good one: set by a module, a default or a rule above. Name the place |
| false positive, `inline_mitigations_already_exist` | Another setting fully closes the same hole. Name it. One that only makes it harder is not enough |
| needs a person | It is meant to be so (a public website, a test account). The owner may request an accepted risk with a reason and an end |
| not enough data | You see the rule but not the value. Or something says that the resource was removed, and no scan worked after that |

Infrastructure code shows what will be built, a cloud check shows what is there. If they differ, say which one the finding is about.
