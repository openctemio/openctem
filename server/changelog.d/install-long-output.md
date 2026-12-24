### Fixed: the installer no longer stops or misreads a long output

- `install.sh` could now and then end without a message right after it wrote `.env`. Running it
  again finished the install.
- When more output followed the line it looks for, it could also stop with "changed between the
  signature check and the pull" although the image was the right one, or report an enrolled sensor
  as not enrolled.
- `backup.sh`, `support.sh` and the off-host backup container read lists the same way and are fixed
  too.
- Docs: none (the documented behaviour is unchanged)
