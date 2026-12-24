# Changelog

## [0.1.0]

First public release.

- `GET /fetch` returns one public web page as markdown, through a site API,
  a plain fetch, an optional browser endpoint or the Wayback Machine.
- SSRF protection on every hop, with the connection pinned to the checked address.
- Hidden and invisible content stripping, prompt-injection flagging and an
  untrusted-content frame.
- Optional bearer-token authentication with `FETCHER_TOKEN`.
