![Laravel Rust Scanner Guard](banners/laravel-rust-scanner-guard.png)

# Laravel Rust Scanner Guard

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard?style=flat-square)](LICENSE.md)

Scanner and bot protection for [Laravel for Rust](https://laravel.com/rust). A global middleware that:

- rejects IPs and CIDR ranges on a blocklist (IPv4 and IPv6), and lets an ignore list through untouched;
- bans an IP that probes scanner paths (`wp-login*`, `.env*`, `*.git/config`, ...), sends a blocked user agent, comes from a blocked ASN or floods the app with 404s;
- answers banned IPs with a plain 404, so a scanner can't tell "banned" from "not here";
- escalates repeat offenders (1 day → 7 days → 30 days ...), opt-in.

Bans are rows in `scanner_guard_bans` (the IP only as a salted hash, unless you turn on `store_details`), cached for the fast path. Around them:

- denylist sinks: push the blocked IPs to the web server, CDN or WAF so they stop before the app (sink crates below);
- daily stats that outlive the ban rows, and pruning;
- optional IP reputation of each new ban and AbuseIPDB reports, via [laravel-rust-ip-reputation](https://github.com/jeffersongoncalves/laravel-rust-ip-reputation);
- runtime block/ignore entries in the database, next to the config lists.

Rust port of [jeffersongoncalves/laravel-scanner-guard](https://github.com/jeffersongoncalves/laravel-scanner-guard), core only. Not ported yet (planned for 0.2+):

- the `http` and `cache` drivers: satellites forwarding bans to a central app, and pulling its denylist;
- the central-app endpoints for scanner-guard-agent: forwarded bans, denylist, heartbeat, events, agent rules, nginx rules, metrics;
- fleet-wide thresholds and the reputation early ban;
- inventory, snapshots, topology and findings;
- the import, ban-report, whois and backfill-hosts commands.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }
laravel-rust-visitor-fingerprint = { git = "https://github.com/jeffersongoncalves/laravel-rust-visitor-fingerprint" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        // IP hashing (and the ASN, for asn_blocklist).
        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);
        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);
    })
```

The provider registers the migration (`scanner_guard_bans`, `scanner_guard_ban_daily_stats`, `scanner_guard_blocklist`), the middleware (global, so it also sees requests that match no route), the commands and their schedule.

Behind a proxy or a CDN, set the app's [trusted proxies](https://laravel.com/rust/docs), or every visitor has the proxy's IP and one ban blocks everyone.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SCANNER_GUARD_ENABLED` | `true` | Master switch of the middleware |
| `SCANNER_GUARD_BAN_THRESHOLD` | `3` | Scanner-path hits that ban |
| `SCANNER_GUARD_BAN_WINDOW` | `300` | Seconds the hits are counted in |
| `SCANNER_GUARD_BAN_DURATION` | `86400` | Seconds a ban lasts (without escalation) |
| `SCANNER_GUARD_ESCALATION_LOOKBACK_DAYS` | `365` | How far back an earlier ban counts as an offense |
| `SCANNER_GUARD_NOT_FOUND_THRESHOLD` | — | 404s that ban (off when unset). Keep it high, e.g. 20 |
| `SCANNER_GUARD_NOT_FOUND_WINDOW` | `60` | Seconds the 404s are counted in |
| `SCANNER_GUARD_BLOCK_EMPTY_USER_AGENT` | `false` | Reject a missing or blank user agent |
| `SCANNER_GUARD_USER_AGENT_ACTION` | `ban` | `ban` or `reject` |
| `SCANNER_GUARD_STORE_DETAILS` | `false` | Keep the IP and the path on each ban, encrypted with `APP_KEY` |
| `SCANNER_GUARD_STORE` | default store | Cache store for counters and the fast path. Several servers: use a shared one (redis) |
| `SCANNER_GUARD_NEGATIVE_CACHE_TTL` | `60` | Seconds a "not banned" answer is cached (0 = off) |
| `SCANNER_GUARD_RESPONSE_STATUS` | `404` | Status of a rejected request |
| `SCANNER_GUARD_SYNC_ON_BAN` | `true` | Sync the sinks after each new ban |
| `SCANNER_GUARD_RETENTION_DAYS` | `90` | Days expired ban rows are kept at most |
| `SCANNER_GUARD_PURGE_EXPIRED_AFTER_DAYS` | `0` (none with `STORE_DETAILS`) | Days after expiring that a ban row is deleted |
| `SCANNER_GUARD_AUTO_PRUNE` | `true` | Schedule aggregate-and-prune daily |
| `SCANNER_GUARD_REPUTATION_CHECK` | `false` | Keep each new ban's reputation verdict |
| `SCANNER_GUARD_REPUTATION_REPORT` | `false` | Report bans to AbuseIPDB |
| `SCANNER_GUARD_REPUTATION_DRIVER` | ip-reputation's | Provider for the check |

Lists live in `ScannerGuardConfig`; set them in the app:

```rust
use laravel_rust_scanner_guard::ScannerGuardConfig;

Application::configure()
    .with_config(|config, _| {
        let guard = config.section_mut::<ScannerGuardConfig>();
        guard.scanner_paths.push("my-old-admin/*".into());
        guard.ip_blocklist = vec!["185.177.72.0/24".into()];
        guard.ip_ignore = vec!["203.0.113.10".into()];      // your own (ranges wider than /8 or /16 are ignored)
        guard.user_agent_blocklist.patterns = vec!["zgrab*".into(), "*masscan*".into()];
        guard.asn_blocklist = vec!["AS16276".into()];       // needs a geo driver with ASNs (ip_api)
        guard.escalation = vec![86_400, 604_800, 2_592_000]; // 1d, 7d, 30d (last repeats)
    })
```

Patterns are fnmatch-style (`*`, `?`), case-insensitive; a path is matched without its leading slash. `[classes]` aren't supported.

## Usage

The middleware does the work. In order: ignored IP → pass; blocked IP → reject; banned → reject; blocked user agent → (ban and) reject; blocked ASN → ban and reject; scanner path → count, ban at the threshold; otherwise the app answers, and its 404s count toward the flood rule.

```rust
use laravel::container::Inject;
use laravel_rust_scanner_guard::{BanRequest, KIND_IP, ScannerGuard};

async fn admin(guard: Inject<ScannerGuard>) -> laravel::Result<()> {
    guard.ban(BanRequest {
        duration: Some(3600),
        ..BanRequest::new("203.0.113.9", "manual", "abuse report")
    }).await?;                                           // None when ignored or already being banned
    guard.unban("203.0.113.9").await?;
    guard.block(KIND_IP, "198.51.100.0/24", Some("botnet")).await?; // runtime blocklist (also: KIND_USER_AGENT, KIND_IGNORE)
    let bans = guard.active_bans().await?;
    Ok(())
}
```

```bash
cargo run -- scanner-guard:ban 203.0.113.9 --duration=3600
cargo run -- scanner-guard:unban 203.0.113.9
cargo run -- scanner-guard:sync-denylist          # also every minute, when there are sinks
cargo run -- scanner-guard:aggregate-and-prune    # also daily; --rebuild recounts the days
```

### Denylist sinks

A sink blocks before the app. It gets the full list every time: valid static `ip_blocklist` entries first (reason `static`, no expiry), then one entry per banned IP with its latest expiry. Bans whose raw IP is gone (evicted from the cache, no `store_details`) or that are now ignored are left out.

Sink crates add themselves from their provider; to write your own:

```rust
use laravel_rust_scanner_guard::{DenylistEntry, DenylistSink, ScannerGuard, SinkFuture};

struct MySink;

impl DenylistSink for MySink {
    fn name(&self) -> &str { "my-sink" }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move {
            // replace the whole blocked set with `entries`
            Ok(())
        })
    }
}

// in a provider's boot:
// app.resolve::<ScannerGuard>().await.add_sink(MySink);
```

Syncs share a cache lock, so they never overlap; a failing sink is logged and the command exits with an error, the other sinks still run.

A sink that writes a config file can use `sync_file(path, contents, reload_command)`: it writes only when the content changed (temp file + rename), runs the reload command, and retries a failed reload on the next sync. `comment(entry)` gives the `# reason, expires ...` line.

### IP reputation

Register `laravel_rust_ip_reputation::IpReputationServiceProvider` (and its API keys), then turn on `SCANNER_GUARD_REPUTATION_CHECK` and/or `SCANNER_GUARD_REPUTATION_REPORT`. After each new ban, in a background task, the verdict lands in the ban's `reputation` (`malicious`, `suspicious`, `clean`) and `reputation_details` columns, and the ban is reported to AbuseIPDB with the categories of its reason (`ReputationConfig::categories`). The comment, public, is the reason and the path or the match: never personal data. A full quota skips the check (the PHP package retries it later).

## Errors

Methods return `laravel::Result`: a cache or database failure, a missing `VisitorFingerprintServiceProvider`, or an invalid IP given to `ban`. In the middleware such an error fails the request, as in the PHP package.

## Testing

```bash
cargo test
```

On Windows the database tests need Linux (sqlite paths): run them in Docker.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
