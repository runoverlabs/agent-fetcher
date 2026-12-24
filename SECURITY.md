# Security policy

## Reporting

**Do not open a public issue.** Use GitHub's private vulnerability reporting:
<https://github.com/runoverlabs/agent-fetcher/security/advisories/new>

Say what you sent, what you expected to be refused and what happened instead.
A reproduction against your own instance is ideal.

## In scope

- Making the service connect to a non-public address, or to a port other than
  80 and 443, in the direct, API or archive tiers.
- Getting past `FETCHER_TOKEN`, or getting it into a response or a log.
- Page content escaping the untrusted-content frame.
- Hidden or invisible content of a kind the README says is stripped, reaching
  the returned text.
- A single request that takes the whole service down.

## Out of scope

- Visible text that persuades a model. The detector only flags; see
  "Honest limits" in the README.
- Data an agent puts into a URL it asks for.
- What the external browser endpoint connects to by itself; isolating it is the
  operator's job.
- Running without `FETCHER_TOKEN` on a network you do not trust.

## Supported versions

Only the latest release is supported.
