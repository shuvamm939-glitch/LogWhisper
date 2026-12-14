# LogWhisper

A small Python CLI tool for making sense of application logs.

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

Run it against a log file:

```bash
python -m logwhisper examples/sample.log.example
```

On Windows PowerShell, this command works without adding Python's Scripts folder
to `PATH`:

```bash
py -m logwhisper .\examples\sample.log.example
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

## Development

The project uses Python's standard library and has no runtime dependencies.

To run the tests:

```bash
python -m unittest discover -s tests
```

To check code quality:

```bash
ruff check .
```

CI runs tests on Python 3.10–3.12 and performs Ruff checks on Linux.

## Contributing

Contributions, bug reports, and suggestions are welcome. If you find something that doesn't work as expected, feel free to open an issue or submit a pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md) before contributing.

For security-related concerns, see [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE) for licensing information.
