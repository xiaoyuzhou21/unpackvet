# Security Policy

unpackvet parses untrusted archives, so parser robustness matters:
if you find a way to make it write files, execute code, crash in an
abusable way, or silently pass an archive it should block, please
report it privately.

## Reporting a vulnerability

Use GitHub Private Vulnerability Reporting for this repository:
go to the **Security** tab of
<https://github.com/xiaoyuzhou21/unpackvet> and choose
**Report a vulnerability**. Please do not open a public issue for
security reports.

Include, if you can: the unpackvet version (`unpackvet --version`),
the exact command, the exit code, the `--json` output, and a minimal
archive that reproduces the issue (or a listing of entry names/sizes
if the archive is sensitive).

## Supported versions

Only the latest release is supported with security fixes.
