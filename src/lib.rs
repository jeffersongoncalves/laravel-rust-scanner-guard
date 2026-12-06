//! Scanner and bot protection for Laravel for Rust.
//!
//! [`BlockScannerRequests`] (appended to the global middleware by [`ScannerGuardServiceProvider`])
//! rejects blocked and banned IPs, and bans an IP that probes scanner paths, sends a blocked
//! user agent, comes from a blocked ASN or floods the app with 404s. Bans are rows in
//! `scanner_guard_bans`, cached for the fast path. [`DenylistSink`]s (separate crates: nginx,
//! apache, caddy, ...) get the full denylist from `scanner-guard:sync-denylist`, so banned IPs
//! stop before the app. `scanner-guard:aggregate-and-prune` folds bans into daily stats and
//! prunes old rows.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use laravel::cache::{self, Repository};
use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::crypt::Encrypted;
use laravel::db::Json;
use laravel::foundation::ServiceProvider;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::model::{create, model, update};
use laravel::time::Timestamp;
use laravel::time::civil::Date;
use laravel_rust_ip_reputation::{IpReputation, Provider};
use laravel_rust_visitor_fingerprint::VisitorFingerprint;

pub const REASON_SCANNER_PATH: &str = "scanner_path";
pub const REASON_ASN: &str = "asn_blocklist";
pub const REASON_NOT_FOUND_FLOOD: &str = "not_found_flood";
pub const REASON_USER_AGENT: &str = "user_agent";
pub const REASON_MANUAL: &str = "manual";

/// Blocklist entry kinds.
pub const KIND_IP: &str = "ip";
pub const KIND_USER_AGENT: &str = "user_agent";
pub const KIND_IGNORE: &str = "ignore";

const PREFIX: &str = "scanner-guard";
const DAY: u64 = 86_400;

/// What a blocked user agent gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAgentAction {
    /// Respond with `response_status`.
    Reject,
    /// Reject and record a `user_agent` ban.
    Ban,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAgentBlocklist {
    /// `SCANNER_GUARD_BLOCK_EMPTY_USER_AGENT`, default false.
    pub block_empty: bool,
    /// fnmatch-style, case-insensitive, against the whole user agent.
    pub patterns: Vec<String>,
    /// `SCANNER_GUARD_USER_AGENT_ACTION` (`reject` or `ban`), default `ban`.
    pub action: UserAgentAction,
}

/// IP reputation of new bans, via `laravel-rust-ip-reputation` (register its provider).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReputationConfig {
    /// `SCANNER_GUARD_REPUTATION_DRIVER`; `None` = ip-reputation's default.
    pub provider: Option<Provider>,
    /// `SCANNER_GUARD_REPUTATION_CHECK`: keep each new ban's verdict on its row.
    pub check: bool,
    /// `SCANNER_GUARD_REPUTATION_REPORT`: report bans to AbuseIPDB.
    pub report: bool,
    /// Ban reason → AbuseIPDB categories. A reason not listed isn't reported.
    pub categories: BTreeMap<String, Vec<u8>>,
}

impl Default for ReputationConfig {
    fn default() -> Self {
        Self {
            provider: None,
            check: false,
            report: false,
            categories: [
                ("scanner_path", vec![21, 19]),
                ("not_found_flood", vec![19, 21]),
                ("user_agent", vec![19]),
                ("web_attack", vec![21]),
                ("web_login", vec![18, 21]),
                ("bad_request", vec![14, 21]),
                ("ssh_bruteforce", vec![18, 22]),
            ]
            .into_iter()
            .map(|(reason, categories)| (reason.to_owned(), categories))
            .collect(),
        }
    }
}

/// Package config. Env vars cover the switches; set the lists in the app's `with_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScannerGuardConfig {
    /// `SCANNER_GUARD_ENABLED`, default true.
    pub enabled: bool,
    /// Append [`BlockScannerRequests`] to the global middleware. Default true.
    pub middleware: bool,
    /// `SCANNER_GUARD_STORE_DETAILS`: keep the IP and path on each ban, encrypted with `APP_KEY`.
    pub store_details: bool,
    /// fnmatch-style, case-insensitive, against the path without its leading slash.
    pub scanner_paths: Vec<String>,
    /// `SCANNER_GUARD_BAN_THRESHOLD`: scanner-path hits within `ban_window` that ban. Default 3.
    pub ban_threshold: i64,
    /// `SCANNER_GUARD_BAN_WINDOW`, seconds, default 300.
    pub ban_window: u64,
    /// `SCANNER_GUARD_BAN_DURATION`, seconds, default 86400.
    pub ban_duration: u64,
    /// Ban seconds per offense (the last repeats). Empty = off: every ban lasts `ban_duration`.
    pub escalation: Vec<u64>,
    /// `SCANNER_GUARD_ESCALATION_LOOKBACK_DAYS`, default 365.
    pub escalation_lookback_days: u64,
    pub escalation_reasons: Vec<String>,
    /// `SCANNER_GUARD_NOT_FOUND_THRESHOLD`: 404s within `not_found_window` that ban. `None` = off.
    pub not_found_threshold: Option<i64>,
    /// `SCANNER_GUARD_NOT_FOUND_WINDOW`, seconds, default 60.
    pub not_found_window: u64,
    /// ASNs (`AS16276`) to ban at once. Needs a visitor-fingerprint geo driver that knows the ASN.
    pub asn_blocklist: Vec<String>,
    /// IPs and CIDR ranges always rejected; never expire, never written as bans.
    pub ip_blocklist: Vec<String>,
    /// IPs and CIDR ranges never blocked or banned (ranges wider than /8 or /16 are ignored).
    pub ip_ignore: Vec<String>,
    pub user_agent_blocklist: UserAgentBlocklist,
    pub reputation: ReputationConfig,
    /// `SCANNER_GUARD_STORE`: cache store; `None` = the default store.
    pub store: Option<String>,
    /// `SCANNER_GUARD_NEGATIVE_CACHE_TTL`, seconds a "not banned" answer is cached. Default 60.
    pub negative_cache_ttl: u64,
    /// `SCANNER_GUARD_RESPONSE_STATUS`, default 404.
    pub response_status: u16,
    /// `SCANNER_GUARD_SYNC_ON_BAN`: sync the sinks after each new ban. Default true.
    pub sync_on_ban: bool,
    /// `SCANNER_GUARD_RETENTION_DAYS`, default 90.
    pub retention_days: u64,
    /// `SCANNER_GUARD_PURGE_EXPIRED_AFTER_DAYS`: delete bans expired this long ago. Default 0;
    /// `None` (the default with `store_details`) keeps them until `retention_days`.
    pub purge_expired_after_days: Option<u64>,
    /// `SCANNER_GUARD_AUTO_PRUNE`: schedule aggregate-and-prune daily. Default true.
    pub auto_prune: bool,
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}

impl Default for ScannerGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            middleware: true,
            store_details: false,
            scanner_paths: strings(&[
                "wp-admin*",
                "wp-login*",
                "wp-json*",
                "wp-content*",
                "wp-includes*",
                "wordpress*",
                "xmlrpc.php",
                "*.git/config",
                "*.git/HEAD",
                ".env*",
                ".docker/*",
                ".aws/*",
                ".vscode/sftp.json",
                "config.json",
                "*phpmyadmin*",
                "*pma*",
                "adminer*.php",
                "phpinfo.php",
                "vendor/phpunit/*",
                "_ignition/execute-solution",
                "laravel/.env",
                "server-status",
                "server-info",
                "cgi-bin/*",
                "actuator/*",
                "owa/auth/logon.jsp",
                "sitecore/*",
                "umbraco/*",
                "jenkins/*",
                "solr/*",
                "geoserver/*",
                "ALFA_DATA/*",
            ]),
            ban_threshold: 3,
            ban_window: 300,
            ban_duration: DAY,
            escalation: Vec::new(),
            escalation_lookback_days: 365,
            escalation_reasons: strings(&[
                REASON_SCANNER_PATH,
                REASON_NOT_FOUND_FLOOD,
                REASON_USER_AGENT,
            ]),
            not_found_threshold: None,
            not_found_window: 60,
            asn_blocklist: Vec::new(),
            ip_blocklist: Vec::new(),
            ip_ignore: Vec::new(),
            user_agent_blocklist: UserAgentBlocklist {
                block_empty: false,
                patterns: Vec::new(),
                action: UserAgentAction::Ban,
            },
            reputation: ReputationConfig::default(),
            store: None,
            negative_cache_ttl: 60,
            response_status: 404,
            sync_on_ban: true,
            retention_days: 90,
            purge_expired_after_days: Some(0),
            auto_prune: true,
        }
    }
}

/// One ban (active until `expires_at`).
#[model(table = "scanner_guard_bans")]
pub struct Ban {
    pub id: i64,
    /// Salted hash of the IP (visitor-fingerprint's `hash_ip`).
    pub ip_hash: String,
    pub reason: String,
    pub matched_value: String,
    pub hit_count: i64,
    pub banned_at: Timestamp,
    pub expires_at: Timestamp,
    /// 1-based offense when escalation is on.
    pub offense: Option<i32>,
    pub source: Option<String>,
    /// The IP, `store_details` only.
    #[serde(skip)]
    pub ip: Option<Encrypted<String>>,
    /// The path without its query string, `store_details` only.
    #[serde(skip)]
    pub path: Option<Encrypted<String>>,
    pub host: Option<String>,
    /// `malicious`, `suspicious` or `clean`, with reputation check on.
    pub reputation: Option<String>,
    pub reputation_details: Option<Json<serde_json::Value>>,
}

/// Label → count.
pub type Counts = BTreeMap<String, u64>;

/// One day of bans, kept after the ban rows are pruned.
#[model(table = "scanner_guard_ban_daily_stats")]
pub struct BanDailyStat {
    pub id: i64,
    pub date: Date,
    pub bans_count: i64,
    pub hits_total: i64,
    pub reason_stats: Option<Json<Counts>>,
    /// The day's 10 most banned matched values.
    pub top_matched_values: Option<Json<Counts>>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A runtime block/ignore entry (`kind`: [`KIND_IP`], [`KIND_USER_AGENT`], [`KIND_IGNORE`]),
/// merged with the config lists.
#[model(table = "scanner_guard_blocklist")]
pub struct BlocklistEntry {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub note: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// One line of the denylist: an IP or CIDR, why, and until when (`None` = static entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenylistEntry {
    pub ip: String,
    /// `static` or a ban reason, limited to `[A-Za-z0-9_.-]`.
    pub reason: String,
    pub expires_at: Option<Timestamp>,
}

pub type SinkFuture<'a> = Pin<Box<dyn Future<Output = laravel::Result<()>> + Send + 'a>>;

/// Pushes the denylist to something that blocks before the app (web server, CDN, WAF). Gets the
/// full list every time: replace the previous state, never diff.
pub trait DenylistSink: Send + Sync + 'static {
    /// Name for logs.
    fn name(&self) -> &str;

    /// Replace the blocked set with `entries` (static entries first). An error marks this sink
    /// failed for the run; the others still run.
    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a>;
}

/// fnmatch without flags (`*` and `?`, `*` crosses `/`), ASCII case-insensitive.
fn fnmatch(pattern: &[u8], value: &[u8]) -> bool {
    match pattern.split_first() {
        None => value.is_empty(),
        Some((b'*', rest)) => (0..=value.len()).any(|i| fnmatch(rest, &value[i..])),
        Some((&p, rest)) => value.split_first().is_some_and(|(&v, tail)| {
            (p == b'?' || p.eq_ignore_ascii_case(&v)) && fnmatch(rest, tail)
        }),
    }
}

fn matches(pattern: &str, value: &str) -> bool {
    // ponytail: no [class] support, PHP's fnmatch has it; add if a pattern needs it.
    fnmatch(pattern.as_bytes(), value.as_bytes())
}

/// `203.0.113.9` or `203.0.113.0/24` (IPv4 or IPv6) → network and prefix length.
fn cidr(entry: &str) -> Option<(IpAddr, u8)> {
    let entry = entry.trim();
    let (addr, bits) = match entry.split_once('/') {
        Some((addr, bits)) => (addr.parse::<IpAddr>().ok()?, Some(bits.parse::<u8>().ok()?)),
        None => (entry.parse::<IpAddr>().ok()?, None),
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    (bits <= max).then_some((addr.to_canonical(), bits))
}

fn in_cidr(ip: IpAddr, (network, bits): (IpAddr, u8)) -> bool {
    match (ip.to_canonical(), network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// Whether `ip` is in any of `entries` (IPs or CIDRs; invalid entries never match).
#[must_use]
pub fn ip_in_list(ip: IpAddr, entries: &[String]) -> bool {
    entries
        .iter()
        .filter_map(|entry| cidr(entry))
        .any(|range| in_cidr(ip, range))
}

/// Ignore entries: ranges wider than /8 (IPv4) or /16 (IPv6) are dropped.
fn narrow(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| {
            cidr(entry).is_some_and(|(addr, bits)| bits >= if addr.is_ipv4() { 8 } else { 16 })
        })
        .cloned()
        .collect()
}

/// ASN number of `AS15169 Google LLC` / `15169`.
fn asn_number(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value
        .get(..2)
        .filter(|p| p.eq_ignore_ascii_case("as"))
        .map_or(value, |_| &value[2..]);
    let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
    (!digits.is_empty()).then_some(digits)
}

fn sanitize_reason(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .collect()
}

/// Path without its query string or NULs, at most 2048 characters.
fn clean_path(path: &str) -> String {
    path.split('?')
        .next()
        .unwrap_or_default()
        .replace('\0', "")
        .chars()
        .take(2048)
        .collect()
}

fn clip(value: &str, limit: usize) -> String {
    value.chars().take(limit).collect()
}

fn days(n: u64) -> Duration {
    Duration::from_secs(n * DAY)
}

/// What [`ScannerGuard::ban`] records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BanRequest {
    pub ip: String,
    pub reason: String,
    pub matched_value: String,
    pub hit_count: i64,
    pub path: Option<String>,
    pub host: Option<String>,
    /// Ban seconds instead of `ban_duration`/escalation.
    pub duration: Option<u64>,
}

impl BanRequest {
    #[must_use]
    pub fn new(
        ip: impl Into<String>,
        reason: impl Into<String>,
        matched: impl Into<String>,
    ) -> Self {
        Self {
            ip: ip.into(),
            reason: reason.into(),
            matched_value: matched.into(),
            hit_count: 1,
            ..Self::default()
        }
    }
}

/// The service. Cheap to clone; sinks are shared between clones.
#[derive(Clone)]
pub struct ScannerGuard {
    config: Arc<ScannerGuardConfig>,
    sinks: Arc<RwLock<Vec<Arc<dyn DenylistSink>>>>,
}

impl ScannerGuard {
    #[must_use]
    pub fn new(config: ScannerGuardConfig) -> Self {
        Self {
            config: Arc::new(config),
            sinks: Arc::default(),
        }
    }

    #[must_use]
    pub fn config(&self) -> &ScannerGuardConfig {
        &self.config
    }

    /// Add a denylist sink (sink crates call this from their provider's `boot`).
    pub fn add_sink(&self, sink: impl DenylistSink) {
        if let Ok(mut sinks) = self.sinks.write() {
            sinks.push(Arc::new(sink));
        }
    }

    #[must_use]
    pub fn sinks(&self) -> Vec<Arc<dyn DenylistSink>> {
        self.sinks.read().map(|s| s.clone()).unwrap_or_default()
    }

    fn repository(&self) -> laravel::Result<Repository> {
        self.cache()
    }

    /// The cache store scanner-guard uses (`SCANNER_GUARD_STORE`), for sinks that remember state.
    ///
    /// # Errors
    ///
    /// When the store isn't configured.
    pub fn cache(&self) -> laravel::Result<Repository> {
        match &self.config.store {
            Some(name) => cache::store(name),
            None => cache::manager().default_store(),
        }
    }

    /// Salted hash of `ip`, as stored in `ip_hash`.
    ///
    /// # Errors
    ///
    /// Without a registered `VisitorFingerprintServiceProvider`.
    pub async fn hash_ip(&self, ip: &str) -> laravel::Result<String> {
        Ok(laravel::container::resolve::<VisitorFingerprint>()
            .await?
            .hash_ip(ip))
    }

    /// Runtime entries of `kind`, cached for a minute.
    async fn entries(&self, kind: &str) -> laravel::Result<Vec<String>> {
        let key = format!("{PREFIX}:blocklist");
        let repository = self.repository()?;
        let all: Vec<(String, String)> = match repository.get(&key).await? {
            Some(all) => all,
            None => {
                let all: Vec<(String, String)> = BlocklistEntry::query()
                    .get()
                    .await?
                    .into_iter()
                    .map(|e| (e.kind, e.value))
                    .collect();
                repository.put(&key, &all, Duration::from_secs(60)).await?;
                all
            }
        };
        Ok(all
            .into_iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, v)| v)
            .collect())
    }

    /// Config list plus runtime entries of `kind`.
    async fn list(&self, config: &[String], kind: &str) -> laravel::Result<Vec<String>> {
        let mut list = config.to_vec();
        list.extend(self.entries(kind).await?);
        Ok(list)
    }

    /// Add a runtime entry ([`KIND_IP`], [`KIND_USER_AGENT`] or [`KIND_IGNORE`]); syncs the sinks.
    ///
    /// # Errors
    ///
    /// When the insert fails (a duplicate is a no-op).
    pub async fn block(&self, kind: &str, value: &str, note: Option<&str>) -> laravel::Result<()> {
        let exists = BlocklistEntry::query()
            .filter(BlocklistEntry::kind.eq(kind) & BlocklistEntry::value.eq(value))
            .exists()
            .await?;
        if !exists {
            create!(BlocklistEntry {
                kind: kind.to_owned(),
                value: value.to_owned(),
                note: note.map(str::to_owned),
            })
            .await?;
        }
        self.blocklist_changed().await
    }

    /// Remove a runtime entry; syncs the sinks.
    ///
    /// # Errors
    ///
    /// When the delete fails.
    pub async fn unblock(&self, kind: &str, value: &str) -> laravel::Result<()> {
        BlocklistEntry::query()
            .filter(BlocklistEntry::kind.eq(kind) & BlocklistEntry::value.eq(value))
            .delete()
            .await?;
        self.blocklist_changed().await
    }

    async fn blocklist_changed(&self) -> laravel::Result<()> {
        self.repository()?
            .forget(&format!("{PREFIX}:blocklist"))
            .await?;
        self.queue_sync();
        Ok(())
    }

    /// # Errors
    ///
    /// When the cache or the query fails.
    pub async fn is_ip_ignored(&self, ip: IpAddr) -> laravel::Result<bool> {
        let list = self.list(&self.config.ip_ignore, KIND_IGNORE).await?;
        Ok(ip_in_list(ip, &narrow(&list)))
    }

    /// # Errors
    ///
    /// When the cache or the query fails.
    pub async fn is_ip_blocked(&self, ip: IpAddr) -> laravel::Result<bool> {
        let list = self.list(&self.config.ip_blocklist, KIND_IP).await?;
        Ok(ip_in_list(ip, &list))
    }

    /// `Some("empty")` for a blank user agent with `block_empty`, or the matched pattern.
    ///
    /// # Errors
    ///
    /// When the cache or the query fails.
    pub async fn match_user_agent(&self, user_agent: &str) -> laravel::Result<Option<String>> {
        let rules = &self.config.user_agent_blocklist;
        if user_agent.trim().is_empty() {
            return Ok(rules.block_empty.then(|| "empty".to_owned()));
        }
        let patterns = self.list(&rules.patterns, KIND_USER_AGENT).await?;
        Ok(patterns.into_iter().find(|p| matches(p, user_agent)))
    }

    /// The scanner path pattern `path` matches (leading slash ignored).
    #[must_use]
    pub fn match_scanner_path(&self, path: &str) -> Option<&str> {
        let path = path.trim_start_matches('/');
        self.config
            .scanner_paths
            .iter()
            .find(|pattern| matches(pattern, path))
            .map(String::as_str)
    }

    /// Whether `asn` (`AS16276 OVH SAS` or `16276`) is in `asn_blocklist`.
    #[must_use]
    pub fn is_asn_blocked(&self, asn: &str) -> bool {
        asn_number(asn).is_some_and(|asn| {
            self.config
                .asn_blocklist
                .iter()
                .any(|entry| asn_number(entry).as_ref() == Some(&asn))
        })
    }

    /// Whether the IP with `hash` has an active ban (cache first, then the database).
    ///
    /// # Errors
    ///
    /// When the cache or the query fails.
    pub async fn is_banned(&self, hash: &str) -> laravel::Result<bool> {
        let repository = self.repository()?;
        let ban_key = format!("{PREFIX}:ban:{hash}");
        let free_key = format!("{PREFIX}:not-banned:{hash}");
        if repository.has(&ban_key).await? {
            return Ok(true);
        }
        if repository.has(&free_key).await? {
            return Ok(false);
        }
        let now = Timestamp::now();
        let latest = Ban::query()
            .filter(Ban::ip_hash.eq(hash) & Ban::expires_at.gt(now))
            .order_by(Ban::expires_at.desc())
            .first()
            .await?;
        match latest {
            Some(ban) => {
                let left = ban.expires_at.as_second() - now.as_second();
                repository
                    .put(
                        &ban_key,
                        true,
                        Duration::from_secs(left.max(1).unsigned_abs()),
                    )
                    .await?;
                Ok(true)
            }
            None => {
                if self.config.negative_cache_ttl > 0 {
                    repository
                        .put(
                            &free_key,
                            true,
                            Duration::from_secs(self.config.negative_cache_ttl),
                        )
                        .await?;
                }
                Ok(false)
            }
        }
    }

    /// Count a hit on the `counter` (`hits`, `not-found`) of `hash`; returns the count within
    /// `window` seconds.
    async fn hit(&self, counter: &str, hash: &str, window: u64) -> laravel::Result<i64> {
        self.repository()?
            .increment_or_add(
                &format!("{PREFIX}:{counter}:{hash}"),
                1,
                Duration::from_secs(window.max(1)),
            )
            .await
    }

    /// The offense this ban would be (`None` with escalation off).
    async fn next_offense(&self, hash: &str) -> laravel::Result<Option<i32>> {
        if self.config.escalation.is_empty() {
            return Ok(None);
        }
        let since = Timestamp::now() - days(self.config.escalation_lookback_days);
        let previous = Ban::query()
            .filter(
                Ban::ip_hash.eq(hash)
                    & Ban::banned_at.ge(since)
                    & Ban::reason.is_in(self.config.escalation_reasons.clone()),
            )
            .order_by(Ban::offense.desc())
            .first()
            .await?;
        Ok(Some(
            previous
                .and_then(|ban| ban.offense)
                .unwrap_or(0)
                .saturating_add(1),
        ))
    }

    fn duration_for(&self, offense: Option<i32>) -> u64 {
        let steps = &self.config.escalation;
        match offense {
            Some(offense) if !steps.is_empty() => {
                let index = usize::try_from(offense - 1)
                    .unwrap_or(0)
                    .min(steps.len() - 1);
                steps[index]
            }
            _ => self.config.ban_duration,
        }
    }

    /// Ban an IP. `None` when the IP is ignored or another request is already banning it.
    ///
    /// # Errors
    ///
    /// When the cache or the insert fails, or without visitor-fingerprint.
    pub async fn ban(&self, request: BanRequest) -> laravel::Result<Option<Ban>> {
        let Ok(ip) = request.ip.parse::<IpAddr>() else {
            return Err(laravel::Error::msg(format!("invalid IP: {}", request.ip)));
        };
        if self.is_ip_ignored(ip).await? {
            return Ok(None);
        }
        let ip = ip.to_canonical().to_string();
        let hash = self.hash_ip(&ip).await?;
        let repository = self.repository()?;
        let claim = Duration::from_secs(self.config.ban_duration.clamp(1, 60));
        if !repository
            .add(&format!("{PREFIX}:banning:{hash}"), true, claim)
            .await?
        {
            return Ok(None);
        }

        let offense = match request.duration {
            Some(_) => None,
            None => self.next_offense(&hash).await?,
        };
        let seconds = request
            .duration
            .unwrap_or_else(|| self.duration_for(offense));
        let now = Timestamp::now();
        let expires_at = now + Duration::from_secs(seconds);
        let details = self.config.store_details;
        let ban = create!(Ban {
            ip_hash: hash.clone(),
            reason: clip(&request.reason, 30),
            matched_value: clip(&request.matched_value, 255),
            hit_count: request.hit_count.max(1),
            banned_at: now,
            expires_at,
            offense,
            source: None::<String>,
            ip: details.then(|| ip.clone()),
            path: request.path.as_deref().filter(|_| details).map(clean_path),
            host: request
                .host
                .as_deref()
                .map(|h| clip(&h.to_lowercase(), 255)),
            reputation: None::<String>,
            reputation_details: None::<Json<serde_json::Value>>,
        })
        .await?;

        let ttl = Duration::from_secs(seconds.max(1));
        repository
            .put(&format!("{PREFIX}:ban:{hash}"), true, ttl)
            .await?;
        repository
            .put(&format!("{PREFIX}:raw-ip:{hash}"), &ip, ttl)
            .await?;
        for key in ["not-banned", "hits", "not-found"] {
            repository.forget(&format!("{PREFIX}:{key}:{hash}")).await?;
        }
        tracing::warn!(
            reason = %ban.reason,
            matched = %ban.matched_value,
            hits = ban.hit_count,
            offense = ?ban.offense,
            "scanner-guard: banned an IP"
        );

        let reputation = &self.config.reputation;
        if reputation.check || reputation.report {
            let guard = self.clone();
            let (id, path) = (ban.id, request.path.clone());
            let _ = laravel::task::background(async move {
                guard.reputation(id, &ip, path.as_deref()).await;
                Ok(())
            });
        }
        if self.config.sync_on_ban {
            self.queue_sync();
        }
        Ok(Some(ban))
    }

    /// Check (and report) the reputation of a new ban. Failures are logged, never raised.
    async fn reputation(&self, ban_id: i64, ip: &str, path: Option<&str>) {
        let Ok(service) = laravel::container::resolve::<IpReputation>().await else {
            tracing::warn!("scanner-guard: reputation is on but IpReputation isn't registered");
            return;
        };
        let config = &self.config.reputation;
        let Ok(Some(mut ban)) = Ban::find(ban_id).await else {
            return;
        };
        if config.check {
            // ponytail: a full quota skips the check; PHP retries the job later.
            match service.check(ip, false, config.provider).await {
                Ok(result) => {
                    let details = serde_json::to_value(&result).ok().map(Json);
                    if let Err(error) = update!(ban {
                        reputation: Some(result.verdict().to_owned()),
                        reputation_details: details,
                    })
                    .await
                    {
                        tracing::warn!(%error, "scanner-guard: storing the reputation failed");
                    }
                }
                Err(error) => tracing::warn!(%error, "scanner-guard: reputation check failed"),
            }
        }
        if config.report
            && let Some(categories) = config.categories.get(&ban.reason).filter(|c| !c.is_empty())
        {
            let target = path.map_or(ban.matched_value.as_str(), |p| p);
            let comment = clip(&format!("{}: {target}", ban.reason), 300);
            if let Err(error) = service.report(ip, categories, Some(&comment), None).await {
                tracing::warn!(%error, "scanner-guard: AbuseIPDB report failed");
            }
        }
    }

    /// Lift every active ban of `ip`. Returns how many rows were deleted.
    ///
    /// # Errors
    ///
    /// When the cache or the delete fails.
    pub async fn unban(&self, ip: &str) -> laravel::Result<u64> {
        let hash = self.hash_ip(ip).await?;
        let deleted = Ban::query()
            .filter(Ban::ip_hash.eq(hash.as_str()) & Ban::expires_at.gt(Timestamp::now()))
            .delete()
            .await?;
        let repository = self.repository()?;
        for key in [
            "ban",
            "raw-ip",
            "banning",
            "hits",
            "not-found",
            "not-banned",
        ] {
            repository.forget(&format!("{PREFIX}:{key}:{hash}")).await?;
        }
        self.queue_sync();
        Ok(deleted)
    }

    /// Active bans, newest first.
    ///
    /// # Errors
    ///
    /// When the query fails.
    pub async fn active_bans(&self) -> laravel::Result<Vec<Ban>> {
        Ban::query()
            .filter(Ban::expires_at.gt(Timestamp::now()))
            .order_by(Ban::id.desc())
            .get()
            .await
    }

    /// What the sinks get: valid static `ip_blocklist` entries (config + runtime) first, then
    /// one entry per actively banned IP with its latest expiry. Bans whose raw IP is gone (not in
    /// the cache, no `store_details`) or that are now ignored are left out.
    ///
    /// # Errors
    ///
    /// When the cache or a query fails.
    pub async fn denylist_entries(&self) -> laravel::Result<Vec<DenylistEntry>> {
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for entry in self.list(&self.config.ip_blocklist, KIND_IP).await? {
            let entry = entry.trim().to_owned();
            if cidr(&entry).is_some() && seen.insert(entry.clone()) {
                entries.push(DenylistEntry {
                    ip: entry,
                    reason: "static".into(),
                    expires_at: None,
                });
            }
        }

        let ignore = narrow(&self.list(&self.config.ip_ignore, KIND_IGNORE).await?);
        let repository = self.repository()?;
        let fingerprint = laravel::container::resolve::<VisitorFingerprint>().await?;
        let mut latest: HashMap<String, Ban> = HashMap::new();
        for ban in self.active_bans().await? {
            match latest.get(&ban.ip_hash) {
                Some(kept) if kept.expires_at >= ban.expires_at => {}
                _ => {
                    latest.insert(ban.ip_hash.clone(), ban);
                }
            }
        }
        let mut bans: Vec<Ban> = latest.into_values().collect();
        bans.sort_by_key(|ban| std::cmp::Reverse(ban.id));
        for ban in bans {
            let cached: Option<String> = repository
                .get(&format!("{PREFIX}:raw-ip:{}", ban.ip_hash))
                .await?;
            let raw = cached.or_else(|| ban.ip.as_deref().cloned());
            let Some(ip) = raw
                .and_then(|raw| raw.parse::<IpAddr>().ok())
                .filter(|ip| fingerprint.hash_ip(&ip.to_string()) == ban.ip_hash)
            else {
                continue;
            };
            if ip_in_list(ip, &ignore) || !seen.insert(ip.to_string()) {
                continue;
            }
            entries.push(DenylistEntry {
                ip: ip.to_string(),
                reason: sanitize_reason(&ban.reason),
                expires_at: Some(ban.expires_at),
            });
        }
        Ok(entries)
    }

    /// Push the denylist to every sink, one sync at a time (cache lock). Returns the names of
    /// the sinks that failed; each failure is logged.
    ///
    /// # Errors
    ///
    /// When building the list fails.
    pub async fn sync_denylist(&self) -> laravel::Result<Vec<String>> {
        let sinks = self.sinks();
        if sinks.is_empty() {
            return Ok(Vec::new());
        }
        let lock = self
            .repository()?
            .lock(&format!("{PREFIX}:sync-denylist"), Duration::from_secs(60));
        let synced = lock
            .get(async || {
                let entries = self.denylist_entries().await?;
                let mut failed = Vec::new();
                for sink in &sinks {
                    if let Err(error) = sink.sync(&entries).await {
                        tracing::error!(sink = sink.name(), %error, "scanner-guard: sink sync failed");
                        failed.push(sink.name().to_owned());
                    }
                }
                Ok(failed)
            })
            .await?;
        // ponytail: a sync already running skips this one; it already reads the newest bans.
        Ok(synced.unwrap_or_default())
    }

    fn queue_sync(&self) {
        if self.sinks().is_empty() {
            return;
        }
        let guard = self.clone();
        let _ = laravel::task::background(async move { guard.sync_denylist().await.map(|_| ()) });
    }

    /// Fold the days from the oldest ban to yesterday into the daily stats (a day's counters only
    /// grow, so pruned bans don't lower them), then purge and prune ban rows. With `rebuild` the
    /// days are recounted from the rows left. Returns how many ban rows were deleted.
    ///
    /// # Errors
    ///
    /// When a query fails.
    pub async fn aggregate_and_prune(&self, rebuild: bool) -> laravel::Result<u64> {
        let today = laravel::time::today();
        if let Some(oldest) = Ban::query().order_by(Ban::banned_at.asc()).first().await? {
            let mut day = oldest
                .banned_at
                .to_zoned_datetime(laravel::time::tz::TimeZone::UTC)
                .date();
            while day < today {
                self.aggregate_day(day, rebuild).await?;
                day = day.tomorrow()?;
            }
        }
        self.prune().await
    }

    async fn aggregate_day(&self, date: Date, rebuild: bool) -> laravel::Result<()> {
        let from: Timestamp = format!("{date}T00:00:00Z").parse()?;
        let to = from + days(1);
        let bans = Ban::query()
            .filter(Ban::banned_at.ge(from) & Ban::banned_at.lt(to))
            .get()
            .await?;
        let mut reasons = Counts::new();
        let mut matched = Counts::new();
        for ban in &bans {
            *reasons.entry(ban.reason.clone()).or_default() += 1;
            *matched.entry(ban.matched_value.clone()).or_default() += 1;
        }
        let mut top: Vec<(String, u64)> = matched.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(10);
        let mut count = i64::try_from(bans.len()).unwrap_or(i64::MAX);
        let mut hits: i64 = bans.iter().map(|b| b.hit_count).sum();
        let mut top: Counts = top.into_iter().collect();

        let existing = BanDailyStat::query()
            .filter(BanDailyStat::date.eq(date))
            .first()
            .await?;
        if let Some(mut row) = existing {
            if !rebuild {
                count = count.max(row.bans_count);
                hits = hits.max(row.hits_total);
                for (key, n) in row.reason_stats.take().map(|j| j.0).unwrap_or_default() {
                    let slot = reasons.entry(key).or_default();
                    *slot = (*slot).max(n);
                }
                for (key, n) in row
                    .top_matched_values
                    .take()
                    .map(|j| j.0)
                    .unwrap_or_default()
                {
                    let slot = top.entry(key).or_default();
                    *slot = (*slot).max(n);
                }
            }
            update!(row {
                bans_count: count,
                hits_total: hits,
                reason_stats: Some(Json(reasons)),
                top_matched_values: Some(Json(top)),
            })
            .await?;
        } else if count > 0 {
            create!(BanDailyStat {
                date,
                bans_count: count,
                hits_total: hits,
                reason_stats: Some(Json(reasons)),
                top_matched_values: Some(Json(top)),
            })
            .await?;
        }
        Ok(())
    }

    async fn prune(&self) -> laravel::Result<u64> {
        let config = &self.config;
        let now = Timestamp::now();
        let today: Timestamp = format!("{}T00:00:00Z", laravel::time::today()).parse()?;
        let escalating = !config.escalation.is_empty();
        let mut deleted = 0;

        if let Some(after) = config.purge_expired_after_days {
            // Only days already folded into the stats (before today).
            let expired = Ban::query()
                .filter(Ban::expires_at.le(now - days(after)) & Ban::banned_at.lt(today))
                .get()
                .await?;
            let keep = if escalating {
                self.escalation_keepers().await?
            } else {
                HashSet::new()
            };
            let ids: Vec<i64> = expired
                .iter()
                .map(|ban| ban.id)
                .filter(|id| !keep.contains(id))
                .collect();
            for chunk in ids.chunks(500) {
                deleted += Ban::query()
                    .filter(Ban::id.is_in(chunk.to_vec()))
                    .delete()
                    .await?;
            }
        }

        let mut retention = config.retention_days;
        if escalating {
            retention = retention.max(config.escalation_lookback_days);
        }
        deleted += Ban::query()
            .filter(Ban::expires_at.lt(now - days(retention)) & Ban::banned_at.lt(today))
            .delete()
            .await?;
        Ok(deleted)
    }

    /// Each IP's latest escalating ban inside the lookback: kept so escalation still sees it.
    async fn escalation_keepers(&self) -> laravel::Result<HashSet<i64>> {
        let since = Timestamp::now() - days(self.config.escalation_lookback_days);
        let bans = Ban::query()
            .filter(
                Ban::banned_at.ge(since)
                    & Ban::reason.is_in(self.config.escalation_reasons.clone()),
            )
            .get()
            .await?;
        let mut latest: HashMap<&str, &Ban> = HashMap::new();
        for ban in &bans {
            let slot = latest.entry(&ban.ip_hash).or_insert(ban);
            if ban.banned_at > slot.banned_at {
                *slot = ban;
            }
        }
        Ok(latest.values().map(|ban| ban.id).collect())
    }

    fn reject(&self) -> Response {
        Response::new("").with_status(self.config.response_status)
    }
}

/// Rejects blocked/banned IPs and bans scanners. See the crate docs for the order of checks.
#[derive(Clone)]
pub struct BlockScannerRequests {
    guard: ScannerGuard,
}

impl BlockScannerRequests {
    #[must_use]
    pub fn new(guard: ScannerGuard) -> Self {
        Self { guard }
    }
}

impl Middleware for BlockScannerRequests {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let guard = &self.guard;
        let config = guard.config();
        if !config.enabled {
            return Ok(next.run(request).await);
        }
        let ip = request.ip().to_canonical();
        if guard.is_ip_ignored(ip).await? {
            return Ok(next.run(request).await);
        }
        if guard.is_ip_blocked(ip).await? {
            return Ok(guard.reject());
        }
        let ip_text = ip.to_string();
        let hash = guard.hash_ip(&ip_text).await?;
        if guard.is_banned(&hash).await? {
            return Ok(guard.reject());
        }

        let path = request.path().trim_start_matches('/').to_owned();
        let host = Some(request.host());
        let ban = |reason: &str, matched: &str, hits: i64| BanRequest {
            hit_count: hits,
            path: Some(path.clone()),
            host: host.clone(),
            ..BanRequest::new(ip_text.clone(), reason, matched)
        };

        let user_agent = request.header("user-agent").unwrap_or_default().to_owned();
        if let Some(pattern) = guard.match_user_agent(&user_agent).await? {
            if config.user_agent_blocklist.action == UserAgentAction::Ban {
                guard.ban(ban(REASON_USER_AGENT, &pattern, 1)).await?;
            }
            return Ok(guard.reject());
        }

        if !config.asn_blocklist.is_empty() {
            let fingerprint = laravel::container::resolve::<VisitorFingerprint>().await?;
            let geo = fingerprint
                .geo_locate(&ip_text, |name| request.header(name))
                .await;
            if let Some(asn) = geo.asn.filter(|asn| guard.is_asn_blocked(asn)) {
                guard.ban(ban(REASON_ASN, &asn, 1)).await?;
                return Ok(guard.reject());
            }
        }

        if let Some(pattern) = guard.match_scanner_path(&path).map(str::to_owned) {
            let hits = guard.hit("hits", &hash, config.ban_window).await?;
            if hits >= config.ban_threshold {
                guard.ban(ban(REASON_SCANNER_PATH, &pattern, hits)).await?;
                return Ok(guard.reject());
            }
            return Ok(next.run(request).await);
        }

        let response = next.run(request).await;
        if let Some(threshold) = config.not_found_threshold.filter(|&t| t > 0)
            && response.status().as_u16() == 404
        {
            let hits = guard
                .hit("not-found", &hash, config.not_found_window)
                .await?;
            if hits >= threshold {
                guard.ban(ban(REASON_NOT_FOUND_FLOOD, "404", hits)).await?;
            }
        }
        Ok(response)
    }
}

async fn guard() -> laravel::Result<ScannerGuard> {
    Ok((*laravel::container::resolve::<ScannerGuard>().await?).clone())
}

/// `# reason` or `# reason, expires <time>`, for config-file sinks.
#[must_use]
pub fn comment(entry: &DenylistEntry) -> String {
    match entry.expires_at {
        Some(at) => format!("# {}, expires {at}", entry.reason),
        None => format!("# {}", entry.reason),
    }
}

/// Write `contents` to `path` when it changed (temp file + rename, so a reload never reads half
/// a file), then run `reload` (a shell command, e.g. `sudo nginx -s reload`). A `<path>.reload`
/// marker stays while the reload hasn't succeeded, so the next sync runs it again even if the
/// file is already current. A failing reload is logged, not returned: the file is written.
///
/// # Errors
///
/// When the file can't be written.
pub fn sync_file(
    path: &std::path::Path,
    contents: &str,
    reload: Option<&str>,
) -> laravel::Result<()> {
    use std::fs;
    let reload = reload.map(str::trim).filter(|c| !c.is_empty());
    let mut pending = path.as_os_str().to_owned();
    pending.push(".reload");
    let pending = std::path::PathBuf::from(pending);

    if fs::read_to_string(path).ok().as_deref() != Some(contents) {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        if reload.is_some() && !pending.exists() {
            fs::write(&pending, "")?;
        }
        let mut temp = path.as_os_str().to_owned();
        temp.push(format!(".{}.tmp", std::process::id()));
        fs::write(&temp, contents)?;
        if let Err(error) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
    } else if !pending.exists() {
        return Ok(());
    }

    let Some(command) = reload else {
        return Ok(());
    };
    // ponytail: blocking spawn; reloads take milliseconds and run in sync tasks, not requests.
    let output = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", command])
            .output()
    } else {
        std::process::Command::new("sh")
            .args(["-c", command])
            .output()
    };
    let error = match output {
        Ok(out) if out.status.success() => None,
        Ok(out) => {
            let text = if out.stderr.is_empty() {
                out.stdout
            } else {
                out.stderr
            };
            Some(format!(
                "{}: {}",
                out.status,
                String::from_utf8_lossy(&text).trim()
            ))
        }
        Err(error) => Some(error.to_string()),
    };
    match error {
        None => {
            let _ = fs::remove_file(&pending);
        }
        Some(error) => {
            tracing::error!(command, %error, "scanner-guard: reload command failed");
        }
    }
    Ok(())
}

/// `scanner-guard:aggregate-and-prune [--rebuild]`.
#[derive(clap::Parser)]
#[command(
    name = "scanner-guard:aggregate-and-prune",
    about = "Fold bans into daily stats, then purge expired and prune old ban rows"
)]
pub struct AggregateAndPruneCommand {
    /// Recount every day from the ban rows left instead of keeping the higher counters.
    #[arg(long)]
    rebuild: bool,
}

#[laravel::console::command]
impl AggregateAndPruneCommand {
    async fn handle(self) -> laravel::Result<()> {
        let deleted = guard().await?.aggregate_and_prune(self.rebuild).await?;
        println!("Aggregated. Deleted {deleted} ban row(s).");
        Ok(())
    }
}

/// `scanner-guard:sync-denylist`.
#[derive(clap::Parser)]
#[command(
    name = "scanner-guard:sync-denylist",
    about = "Push the denylist (static entries + active bans) to every sink"
)]
pub struct SyncDenylistCommand;

#[laravel::console::command]
impl SyncDenylistCommand {
    async fn handle(self) -> laravel::Result<()> {
        let guard = guard().await?;
        let failed = guard.sync_denylist().await?;
        if !failed.is_empty() {
            return Err(laravel::Error::msg(format!(
                "sink(s) failed: {}",
                failed.join(", ")
            )));
        }
        println!("Synced {} sink(s).", guard.sinks().len());
        Ok(())
    }
}

/// `scanner-guard:ban <ip> [--duration SECONDS]` (reason `manual`).
#[derive(clap::Parser)]
#[command(name = "scanner-guard:ban", about = "Ban an IP by hand")]
pub struct BanCommand {
    ip: String,
    /// Seconds; default `ban_duration`.
    #[arg(long)]
    duration: Option<u64>,
}

#[laravel::console::command]
impl BanCommand {
    async fn handle(self) -> laravel::Result<()> {
        let request = BanRequest {
            duration: self.duration,
            ..BanRequest::new(&self.ip, REASON_MANUAL, "cli")
        };
        match guard().await?.ban(request).await? {
            Some(ban) => println!("Banned {} until {}.", self.ip, ban.expires_at),
            None => println!("{} is ignored or being banned already.", self.ip),
        }
        Ok(())
    }
}

/// `scanner-guard:unban <ip>`.
#[derive(clap::Parser)]
#[command(name = "scanner-guard:unban", about = "Lift every active ban of an IP")]
pub struct UnbanCommand {
    ip: String,
}

#[laravel::console::command]
impl UnbanCommand {
    async fn handle(self) -> laravel::Result<()> {
        let deleted = guard().await?.unban(&self.ip).await?;
        println!("Lifted {deleted} ban(s) of {}.", self.ip);
        Ok(())
    }
}

/// Reads `SCANNER_GUARD_*`, registers [`ScannerGuard`], the migration, the global middleware
/// [`BlockScannerRequests`], the commands, the daily aggregate-and-prune and the per-minute denylist sync.
pub struct ScannerGuardServiceProvider;

impl ServiceProvider for ScannerGuardServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let d = ScannerGuardConfig::default();
        let flag = |name: &str, default: bool| env.get::<bool>(name).unwrap_or(default);
        let number = |name: &str, default: u64| env.get::<u64>(name).unwrap_or(default);
        let filled = |name: &str| env.get::<String>(name).filter(|v| !v.trim().is_empty());
        let store_details = flag("SCANNER_GUARD_STORE_DETAILS", d.store_details);
        let purge = match filled("SCANNER_GUARD_PURGE_EXPIRED_AFTER_DAYS") {
            Some(days) => days.trim().parse().ok(),
            None => (!store_details).then_some(0),
        };
        config.set(ScannerGuardConfig {
            enabled: flag("SCANNER_GUARD_ENABLED", d.enabled),
            store_details,
            ban_threshold: env
                .get::<i64>("SCANNER_GUARD_BAN_THRESHOLD")
                .unwrap_or(d.ban_threshold),
            ban_window: number("SCANNER_GUARD_BAN_WINDOW", d.ban_window),
            ban_duration: number("SCANNER_GUARD_BAN_DURATION", d.ban_duration),
            escalation_lookback_days: number(
                "SCANNER_GUARD_ESCALATION_LOOKBACK_DAYS",
                d.escalation_lookback_days,
            ),
            not_found_threshold: env
                .get::<i64>("SCANNER_GUARD_NOT_FOUND_THRESHOLD")
                .filter(|&n| n > 0),
            not_found_window: number("SCANNER_GUARD_NOT_FOUND_WINDOW", d.not_found_window),
            user_agent_blocklist: UserAgentBlocklist {
                block_empty: flag(
                    "SCANNER_GUARD_BLOCK_EMPTY_USER_AGENT",
                    d.user_agent_blocklist.block_empty,
                ),
                action: match filled("SCANNER_GUARD_USER_AGENT_ACTION").as_deref() {
                    Some("reject") => UserAgentAction::Reject,
                    _ => UserAgentAction::Ban,
                },
                ..d.user_agent_blocklist.clone()
            },
            reputation: ReputationConfig {
                provider: filled("SCANNER_GUARD_REPUTATION_DRIVER").and_then(|p| p.parse().ok()),
                check: flag("SCANNER_GUARD_REPUTATION_CHECK", false),
                report: flag("SCANNER_GUARD_REPUTATION_REPORT", false),
                ..d.reputation.clone()
            },
            store: filled("SCANNER_GUARD_STORE"),
            negative_cache_ttl: number("SCANNER_GUARD_NEGATIVE_CACHE_TTL", d.negative_cache_ttl),
            response_status: env
                .get::<u16>("SCANNER_GUARD_RESPONSE_STATUS")
                .unwrap_or(d.response_status),
            sync_on_ban: flag("SCANNER_GUARD_SYNC_ON_BAN", d.sync_on_ban),
            retention_days: number("SCANNER_GUARD_RETENTION_DAYS", d.retention_days),
            purge_expired_after_days: purge,
            auto_prune: flag("SCANNER_GUARD_AUTO_PRUNE", d.auto_prune),
            ..d
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<ScannerGuardConfig>().clone();
        let guard = ScannerGuard::new(config.clone());
        app.instance(guard.clone());
        app.migrations().add(migrations());
        app.commands().add::<AggregateAndPruneCommand>();
        app.commands().add::<SyncDenylistCommand>();
        app.commands().add::<BanCommand>();
        app.commands().add::<UnbanCommand>();

        let sync = guard.clone();
        app.schedule()
            .call(move || {
                let sync = sync.clone();
                async move { sync.sync_denylist().await.map(|_| ()) }
            })
            .name("scanner-guard:sync-denylist")
            .every_minute();
        if config.auto_prune {
            let prune = guard.clone();
            app.schedule()
                .call(move || {
                    let prune = prune.clone();
                    async move { prune.aggregate_and_prune(false).await.map(|_| ()) }
                })
                .name("scanner-guard:aggregate-and-prune")
                .daily();
        }
        if config.middleware {
            // Global, not `web`: probes and 404s hit no route, and the web group only runs on routes.
            app.middleware().append(BlockScannerRequests::new(guard));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnmatch_is_case_insensitive_and_star_crosses_slashes() {
        assert!(matches("wp-admin*", "WP-Admin/setup-config.php"));
        assert!(matches("*.git/config", "app/.git/config"));
        assert!(matches("adminer*.php", "adminer-4.8.php"));
        assert!(matches("?ma", "pma"));
        assert!(!matches("xmlrpc.php", "xmlrpc.php.bak"));
    }

    #[test]
    fn cidr_ranges_cover_v4_v6_and_mapped_addresses() {
        let list = strings(&["185.177.72.0/24", "2001:db8::/32", "bogus", "10.0.0.1"]);
        assert!(ip_in_list("185.177.72.69".parse().unwrap(), &list));
        assert!(ip_in_list("::ffff:185.177.72.1".parse().unwrap(), &list));
        assert!(ip_in_list("2001:db8::1".parse().unwrap(), &list));
        assert!(ip_in_list("10.0.0.1".parse().unwrap(), &list));
        assert!(!ip_in_list("185.177.73.1".parse().unwrap(), &list));
        assert!(ip_in_list(
            "1.2.3.4".parse().unwrap(),
            &strings(&["0.0.0.0/0"])
        ));
        assert!(
            narrow(&strings(&["0.0.0.0/0", "10.0.0.0/7", "10.0.0.0/8"]))
                == strings(&["10.0.0.0/8"])
        );
    }

    #[test]
    fn sync_file_writes_on_change_and_retries_failed_reloads() {
        let dir = std::env::temp_dir().join(format!("sg-sync-file-{}", std::process::id()));
        let path = dir.join("deny.conf");
        let pending = dir.join("deny.conf.reload");
        let _ = std::fs::remove_dir_all(&dir);

        sync_file(&path, "a\n", Some("exit 3")).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a\n");
        assert!(pending.exists(), "failed reload stays pending");

        sync_file(&path, "a\n", Some("exit 0")).unwrap();
        assert!(!pending.exists(), "unchanged file still retries the reload");

        sync_file(&path, "b\n", None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "b\n");
        assert!(!pending.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asn_and_reason_helpers() {
        assert_eq!(asn_number("AS16276 OVH SAS").as_deref(), Some("16276"));
        assert_eq!(asn_number("as16276").as_deref(), Some("16276"));
        assert_eq!(asn_number("OVH"), None);
        assert_eq!(sanitize_reason("scanner path;rm"), "scannerpathrm");
        assert_eq!(clean_path("wp-login.php?x=1\0"), "wp-login.php");
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
