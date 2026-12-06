# Contributing

Bug reports, focused proposals and pull requests are welcome. Please keep changes within BugHunt's existing architecture and describe the user problem they address.

## Report a bug or propose an improvement

Open a GitHub issue with a clear title, steps to reproduce, expected and actual behavior, and relevant environment details (Windows version, Python version, Burp/Jython version, and dependency versions). Remove credentials, cookies, tokens, private target details and captured traffic before sharing logs or examples. For suspected security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

For a proposal, explain the use case and its effect on scope, safety, privacy and dependencies. Avoid attaching real target data.

## Submit a pull request

1. Fork the repository and create a branch for your change.
2. Keep the pull request focused. Explain what changed, why, and how you checked it.
3. Update the README if installation, compatibility or user-visible behavior changes.
4. Do not commit databases, credentials, bridge tokens, fingerprint keys, browser state, logs, exports or captured traffic.
5. Open a pull request describing the change and any limitations. Never include secrets or data from a target without permission.

By submitting a contribution, you agree that it may be distributed under the repository's MIT License.
