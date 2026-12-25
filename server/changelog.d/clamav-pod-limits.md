### Changed: the ClamAV example for Kubernetes runs without root

- The pod of `server/deploy/kubernetes/clamav.yaml` runs as the image's own user, without capabilities or privilege escalation, with the default seccomp profile and a read-only root file system. It writes only to the signatures, `/tmp` and its log directory.
- **Upgrade note:** apply the file again to use it. If you replaced the signatures volume with your own, group 101 must be able to write to it.
- The build file of the GitLab CI tools image sets its working directory with `WORKDIR`; the image has the same tools.
- Docs: server/docs/architecture/file-storage.md
