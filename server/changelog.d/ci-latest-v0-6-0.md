### Changed: the pipeline snippets name CI v0.6.0

- The release table lists CI v0.6.0 as the latest CI runner, so the console's pipeline snippets and the website print v0.6.0. The minimum stays v0.4.0.
- CI v0.6.0 changes how a build behaves when OpenCTEM is down: a scan job that is its own gate, and the `gate` job of the aggregate pipeline, now pass with a loud warning that the results were not uploaded instead of failing the pipeline. Set `OPENCTEM_ON_UPLOAD_ERROR: fail` on a branch that must never pass unjudged. Other errors (a refused token, a rejected request, an untrusted certificate) still fail the job.
- It also compares merged results and merge train pipelines with the target branch tip, so a merge request is no longer blamed for the target branch's findings. It gives clear errors and a working sca job on locked-down and air-gapped runners, and the GitLab `all.yml` template accepts a job left out (`OPENCTEM_CAPABILITIES`).
- Docs: https://docs.openctem.io/scanning/ci-reference/
