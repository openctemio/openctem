### Changed: GitLab CI guide covers the runner's environment

- The GitLab CI guide now pins `openctemio/ci` v0.5.1 (the current release) and has a troubleshooting section for the runner's environment: OpenCTEM unreachable, a private CA, a GitLab without access to the remote template, an air-gapped runner whose sca job cannot download trivy's database (mirror it with `TRIVY_DB_REPOSITORY`), a job started as another user, a read-only root file system, a full disk, a shallow clone and a very large repository.
- Docs: server/docs/how-to/gitlab-ci.md, server/docs/how-to/connect-ci-pipelines.md
