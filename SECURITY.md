# Security

Please report a security problem privately: open this repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue, and do not include real case data or keys.

Useful reports include anything that lets:

- a lookup go to a target that is not in the case, or to a private address
- an API key reach a case folder, a report, a log line or the wrong provider
- text from a source run as code in the report, the CSV file or a terminal
- a changed case still pass `hoopoe verify`
- a real problem stay out of the report, for example behind an old dismissal
- an MCP client open a case, widen one, read keys or read files outside the case folder

## What Hoopoe does not protect against

- **Someone who controls your user account.** They can read your cases and keys. On Windows the key file is encrypted for your account. On Linux and macOS it is a file only you can read, and it is not encrypted.
- **Someone who rewrites a whole case.** The hash chain shows partial changes. To catch a full rewrite, or a report that was swapped, keep the seal Hoopoe prints when it writes the report somewhere else and pass it to `hoopoe verify --seal`.
- **The sources themselves.** They see what you ask. They can be wrong.
