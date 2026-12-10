# Security policy

## Reporting a vulnerability

Please email **[support@lintsure.com](mailto:support@lintsure.com)** with "Security" in the subject. Include what you found, how to reproduce it, and the version or commit.

Please don't open a public GitHub issue for a security problem. We'll reply to confirm we received it and keep you updated until it's resolved.

## Supported versions

Fixes go into the latest release (currently 0.3.x) and the `main` branch. Older versions are not patched.

## What Lintsure does with your code

A scan reads files on your machine and makes no network calls; a test enforces this for the engine. Three commands go online, and only when you run them: `deps --yes`, `scan --send` and `plugin --yes`. See [Privacy and security](https://lintsure.com/docs/privacy-security) in the docs.
