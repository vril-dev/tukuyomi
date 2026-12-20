# Preface

This book is an English-language guide to deploying and operating
**tukuyomi**, an application-edge control plane built around the Coraza +
OWASP CRS WAF.

tukuyomi bundles a reverse proxy, the WAF, request-boundary security controls,
optional PHP-FPM / PSGI Runtime Apps, scheduled jobs, and Center-approved
IoT / Edge device enrollment into a **single binary**. It is designed to be
deployed in front of a web service as a WAF + reverse proxy, while also
managing PHP / Perl Runtime Apps and scheduled jobs from the same binary.

## Who this book is for

- Engineers responsible for deploying and operating a WAF and reverse proxy
  in front of a web service.
- Anyone looking for a single-binary, structured WAF + reverse-proxy product.
- Operators who run PHP-FPM or PSGI applications in-house and want to unify
  their execution layer with the edge.
- Teams who need a Center-approved device identity for IoT / Edge gateways.

The book assumes you are already familiar with the basics of Linux, Docker,
HTTP/HTTPS, TLS, systemd, and reverse proxies. Prior experience with Coraza or
OWASP CRS is not required.

## Reference version

This book covers the **tukuyomi v1.x** series and is updated along with its
releases. The version the content reflects is shown on the cover, the title
page, or the colophon.

If a configuration key or Make target name changes in a later release, treat
the release notes attached to each GitHub Releases tag and the latest
`README.md` in the upstream repository as the authoritative source.

## How to read

Reading Parts I through VII in order takes you from initial validation, to
production operation, to performance evaluation, to regression checks.

- Part I, Introduction: Chapters 1 and 2
- Part II, Deployment: Chapters 3 and 4
- Part III, Reverse proxy: Chapters 5 and 6
- Part IV, WAF and request security: Chapters 7 to 9
- Part V, Runtime Apps and scheduled tasks: Chapters 10 to 12
- Part VI, Operations and troubleshooting: Chapters 13 to 17
- Part VII, Performance and regression: Chapters 18 and 19

Readers who already run tukuyomi and want a single topic can jump straight to
the relevant chapter via the table of contents. Each chapter follows the same
shape — overview → mechanics → configuration example → operational notes —
and reads as a self-contained unit.

The closing **Appendix A: Operator reference** is a dictionary-style reference
that lists every block of `data/conf/config.json` and DB `app_config_*`. When
you need to look up a specific configuration key, going to Appendix A first is
often faster than scanning the prose.

## Conventions

- Source paths, configuration files, DB table names, and Make target names use
  the same spelling as the upstream repository — for example `Proxy Rules >
  Backend Pools`, `make crs-install`, the `waf_events` table — and appear
  verbatim in the text.
- Inline command snippets and key names are typeset as `code` so that they
  remain searchable when you grep the upstream sources.

## Reporting errors

If you find an error or an unclear passage in this book, please report it in
the [GitHub Issues](https://github.com/vril-dev/tukuyomi/issues).

## Disclaimer and trademarks

- This book is provided for information only. You are responsible for any
  deployment, configuration, or operation you carry out based on it. Check the
  behavior in a test environment before you apply it to production.
- The content reflects the version shown on the cover, the title page, or the
  colophon. Behavior and screens may change in later releases.
- A WAF does not guarantee protection against every attack.
- The author and the tukuyomi developers cannot accept liability for damages
  arising from the use of this book. The warranty and liability terms for the
  tukuyomi software itself are in the repository's `LICENSE`.
- Company and product names in this book are trademarks or registered
  trademarks of their respective owners. The ™ and ® symbols are omitted from
  the text.

With that out of the way, Chapter 1 takes the bird's-eye view: where tukuyomi
sits in the picture, and what it bundles into a single binary.
