# Contributing

Contributions are welcome and accepted via pull requests on GitHub.

## Proposals and bug reports

Issues are disabled on this repository, so proposals and fixes go through pull requests.

For a change that touches the public API, the schema or default behaviour, open a **draft pull request** before writing the full implementation. Describe:

- The problem it solves.
- The proposed API, schema or default change.
- Any upgrade impact.

For a bug, open a pull request with a failing test that reproduces it, and the fix if you have one.

Never report a security vulnerability in a pull request. Follow the [security policy](SECURITY.md) instead.

## Guidelines

- Format with `cargo fmt` before committing.
- Keep the linter green: `cargo clippy --all-targets -- -D warnings`.
- Add tests for any new behaviour and make sure the suite passes: `cargo test`.
- One feature/fix per pull request, with a clear description.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit
  messages (`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).

**Happy coding!**
