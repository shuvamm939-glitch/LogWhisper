# Security policy

Please report suspected vulnerabilities privately to the repository owner
instead of filing an issue with exploit details. Include affected versions and
reproduction steps. A response timeline is not guaranteed while this project
is maintained by volunteers.

LogWhisper reads files locally and never executes their contents or makes
network requests. Reports redact common credential patterns, but redaction is
heuristic and cannot guarantee that every secret or personal identifier is
removed. Review reports before sharing them. See README.md for input and format
limits.

The optional Flask UI binds to loopback by default, uses CSRF tokens, generated
temporary filenames, bounded uploads, autoescaped templates, and a restrictive
content security policy. Its in-memory history is intended for local use only;
do not expose the development server to a network. A production deployment
would require authentication, HTTPS, a stable secret key, and a production WSGI
server.
