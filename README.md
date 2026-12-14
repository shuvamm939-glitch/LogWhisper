# LogWhisper

A local-first Python log analyzer with a CLI and a Flask web workspace.

When an application starts throwing errors, finding the same issue buried across hundreds or thousands of log lines can get frustrating. LogWhisper helps with that. It scans log files, groups recurring errors, and gives you a clearer picture of what's happening.

Everything runs locally. No accounts, no external services, and no log data sent anywhere.

## Getting started

**Requirements:** Python 3.10+

Clone the repository and install it (or run the module directly from the checkout):

```bash
git clone <repository-url>
cd LogWhisper
python -m pip install -e .
```

The CLI and analysis engine use the Python standard library. Flask is the only
runtime dependency added for the optional web interface.

Run it against a log file:

```bash
python -m logwhisper examples/sample.example.log
```

Start the web interface on loopback:

```bash
python -m logwhisper.web
```

Then open `http://127.0.0.1:5000`. The server binds to this computer only by
default. Uploads are limited to 32 MB and live temporarily in the operating
system's temporary directory. Recent analyses stay in memory and are cleared
when the server restarts. For a persistent production deployment, configure a
strong Flask `SECRET_KEY`, HTTPS, authentication, and an appropriate WSGI
server; this local tool is not intended to be exposed to a network.

On Windows PowerShell, this command works without adding Python's Scripts folder
to `PATH`:

```bash
py -m logwhisper .\examples\sample.example.log
```

Replace the example with the path to your actual log. `PATH` in the syntax
below is a placeholder, not a literal filename. The `logwhisper` command is
also installed by pip, but may require adding Python's user `Scripts` folder to
`PATH`; `python -m logwhisper` avoids that requirement.

## Usage

```text
python -m logwhisper PATH [--recursive] [--severity LEVEL] [--keyword TEXT]
                [--error-type NAME] [--from-date YYYY-MM-DD]
                [--to-date YYYY-MM-DD] [--format txt|json|html] [-o FILE]
```

A few examples:

```bash
# Scan a single log file
python -m logwhisper app.log

# Scan a directory and include its subdirectories
python -m logwhisper ./logs --recursive

# Show only errors from a particular date
python -m logwhisper app.log --severity error --from-date 2026-01-01

# Find a particular exception
python -m logwhisper app.log --error-type TimeoutError

# Export results as JSON
python -m logwhisper app.log --format json -o report.json

# Generate an HTML report
python -m logwhisper app.log --format html -o report.html
```

Severity and keyword filters can be used together. Severity can also be specified multiple times.

When scanning a directory, LogWhisper checks files in the top-level directory by default. Add `--recursive` to include subdirectories. Symbolic links are skipped.

Reports can be printed directly to the terminal or saved to a file. Existing report files are never overwritten by the `-o` option. When multiple files are scanned, their results are combined into one report.

## What it looks for

LogWhisper supports a few common log formats:

- JSON logs with timestamp, severity, and message fields.
- Common text-based log formats.
- ISO-8601 timestamps.
- Syslog-style month/day timestamps.
- Multi-line exceptions and indented stack traces.

It also identifies common exception and error names, including `Error`, `Exception`, `Fault`, and `Failure`.

Repeated messages are grouped together after normalizing changing decimal and hexadecimal numbers. This makes it easier to spot recurring issues instead of treating every occurrence as a separate problem.

## Privacy and safety

Log files can contain sensitive information, so LogWhisper is designed to work locally.

- No network requests or external services.
- The web server binds to `127.0.0.1` by default.
- Uploads stay outside the static web directory and temporary files are deleted after analysis.
- Web uploads are capped at 32 MB; analysis details and recent history are bounded.
- No execution of log contents.
- No `eval()` or `exec()`.
- Common password, token, API-key, Bearer, GitHub token, and AWS access-key patterns are redacted.
- Symbolic-link inputs are skipped.
- HTML report content is escaped.
- Reports are created without overwriting existing files.

Redaction is pattern-based, not a guarantee that every secret will be detected. Some credentials may still appear in reports, so review them before sharing.

## Resource limits

To keep memory usage under control, LogWhisper limits the amount of detailed information it retains:

- Up to 1,000 detailed events.
- Up to 3 samples per error pattern.
- Up to 10,000 distinct pattern groups.

Severity totals continue to count matching lines even after these storage limits are reached.

Scanning time still depends on the size of the input files. Date filtering may be incomplete for malformed timestamps or files modified during scanning. Records without recognizable timestamps are excluded when date filters are used.

## Web interface

The Flask interface includes Overview, Analyze Logs, Error Explorer, Reports,
and Settings. Uploads reuse the existing Python analyzer and TXT, JSON, and HTML
report renderers; the browser does not reimplement parsing. The analysis request
is synchronous, so the UI shows an indeterminate processing state rather than
inventing a completion percentage. Results are rendered from actual analyzer
counts. The explorer exposes retained samples and stack lines, while summary
counts continue across the full scan.

The web UI retains a smaller bounded detail set (500 events, two samples per
pattern, and 1,000 patterns per analysis) and keeps the five most recent
analyses in process memory. It is intended as a local developer tool, not a
shared multi-user or network-facing service.

## Development

The CLI and analysis engine use Python's standard library. The Flask web UI
uses Flask; development checks are listed in `pyproject.toml` under the `dev`
extra.

To run the tests:

```bash
python -m unittest discover -s tests
python -m logwhisper.web
```

To check code quality:

```bash
ruff check .
```

CI runs tests, Ruff, mypy, and Bandit on Python 3.10 and 3.12 across Linux,
Windows, and macOS.

## Contributing

Contributions, bug reports, and suggestions are welcome. If you find something that doesn't work as expected, feel free to open an issue or submit a pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md) before contributing.

For security-related concerns, see [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE) for licensing information.
