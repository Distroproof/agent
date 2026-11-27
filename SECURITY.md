# Security policy

The agent runs untrusted packages in containers, so we take reports about
it seriously: container escapes, ways around the egress firewall or the
resource limits, ways to make the agent run other images or write outside
its work directory, token leaks, and problems in the archive checks.
Test systems run under gVisor (`runtime = "runsc"`); an escape from gVisor
itself is best reported to the gVisor project as well
(https://gvisor.dev/security).

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security**
tab and choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it, and the agent version
(`distroproof-agent version`). We answer within three working days and
tell you when a fix is released. We credit reporters who want to be named.

## Supported versions

Only the latest release and `main` get security fixes.
