# Contributing

Thanks for helping improve LogWhisper. The project targets Python 3.10+ and has
no runtime dependencies. Please keep parsing streaming, avoid retaining raw
untrusted log content unnecessarily, and escape all report output.

1. Fork and create a focused branch.
2. Add or update tests for behavior changes.
3. Run `python -m unittest discover -s tests` and `ruff check .` when available.
4. Describe the motivation, behavior change, and any security considerations in
   your pull request.

Do not include real credentials, customer logs, or personal data in issues or
fixtures. Use synthetic examples instead.
