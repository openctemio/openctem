### Fixed: the installer no longer misreads a long output

- `install.sh` could stop with "changed between the signature check and the pull" although the image
  was the right one, or report an enrolled sensor as not enrolled, when more output followed the line
  it looks for. `backup.sh`, `support.sh` and the off-host backup container read their lists the same
  way and are fixed too.
- Docs: none, the documented behaviour is unchanged
