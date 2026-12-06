use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::config::Env;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_scanner_guard::{
    Ban, BanDailyStat, BanRequest, DenylistEntry, DenylistSink, KIND_IGNORE, KIND_IP, ScannerGuard,
    ScannerGuardConfig, ScannerGuardServiceProvider, SinkFuture,
};
use laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider;

fn app(db: &str, configure: impl FnOnce(&mut ScannerGuardConfig) + 'static) -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("SESSION_DRIVER", "memory"),
            ("DB_CONNECTION", "primary"),
            (
                "DATABASE_URL",
                &format!("sqlite://target/scanner-guard-{db}.sqlite?mode=rwc"),
            ),
        ]))
        .with_providers(|providers| {
            providers.add(VisitorFingerprintServiceProvider);
            providers.add(ScannerGuardServiceProvider);
        })
        .with_config(move |config, _| configure(config.section_mut::<ScannerGuardConfig>()))
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["*"]);
        })
        .with_routing(|route, _| {
            route.web(|route| {
                route.get("/", || async { "home" });
            });
        })
        .refresh_database()
        .create()
}

async fn status(app: &Application, path: &str, ip: &str, ua: &str) -> u16 {
    app.get(path)
        .header("x-forwarded-for", ip)
        .header("user-agent", ua)
        .await
        .status()
        .as_u16()
}

const UA: &str = "Mozilla/5.0";

#[tokio::test]
async fn scanner_paths_ban_at_the_threshold_and_unban_lifts_it() {
    let app = app("paths", |_| {});
    assert_eq!(status(&app, "/", "203.0.113.9", UA).await, 200);
    assert_eq!(status(&app, "/wp-login.php", "203.0.113.9", UA).await, 404);
    assert_eq!(status(&app, "/.env", "203.0.113.9", UA).await, 404);
    assert_eq!(
        status(&app, "/", "203.0.113.9", UA).await,
        200,
        "2 hits: not yet"
    );
    assert_eq!(status(&app, "/WP-ADMIN/x", "203.0.113.9", UA).await, 404);
    assert_eq!(status(&app, "/", "203.0.113.9", UA).await, 404, "banned");
    assert_eq!(
        status(&app, "/", "203.0.113.10", UA).await,
        200,
        "others pass"
    );

    app.scope(async || {
        let bans = Ban::query().get().await.unwrap();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].reason, "scanner_path");
        assert_eq!(bans[0].matched_value, "wp-admin*");
        assert_eq!(bans[0].hit_count, 3);
        assert!(bans[0].ip.is_none(), "no store_details");
        assert_eq!(
            app.resolve::<ScannerGuard>()
                .await
                .unban("203.0.113.9")
                .await
                .unwrap(),
            1
        );
    })
    .await;
    assert_eq!(status(&app, "/", "203.0.113.9", UA).await, 200);
}

#[tokio::test]
async fn block_and_ignore_lists_and_user_agents() {
    let app = app("lists", |config| {
        config.ip_blocklist = vec!["198.51.100.0/24".into()];
        config.ip_ignore = vec!["192.0.2.7".into(), "0.0.0.0/0".into()];
        config.user_agent_blocklist.patterns = vec!["*masscan*".into()];
        config.ban_threshold = 1;
    });
    assert_eq!(status(&app, "/", "198.51.100.20", UA).await, 404);
    for _ in 0..3 {
        assert_eq!(status(&app, "/wp-login.php", "192.0.2.7", UA).await, 404);
    }
    assert_eq!(status(&app, "/", "192.0.2.7", UA).await, 200, "ignored IP");
    assert_eq!(status(&app, "/", "192.0.2.8", "MASSCAN/1.3").await, 404);
    assert_eq!(status(&app, "/", "192.0.2.8", UA).await, 404, "UA ban");

    app.scope(async || {
        let guard = app.resolve::<ScannerGuard>().await;
        guard.block(KIND_IP, "192.0.2.50", None).await.unwrap();
        guard.block(KIND_IGNORE, "192.0.2.8", None).await.unwrap();
        let reasons: Vec<String> = Ban::query()
            .get()
            .await
            .unwrap()
            .into_iter()
            .map(|b| b.reason)
            .collect();
        assert_eq!(reasons, ["user_agent"], "the ignored IP never got a ban");
    })
    .await;
    assert_eq!(
        status(&app, "/", "192.0.2.50", UA).await,
        404,
        "runtime block"
    );
    assert_eq!(
        status(&app, "/", "192.0.2.8", UA).await,
        200,
        "runtime ignore"
    );
}

#[tokio::test]
async fn not_found_floods_ban() {
    let app = app("flood", |config| config.not_found_threshold = Some(3));
    for _ in 0..3 {
        assert_eq!(status(&app, "/nope", "203.0.113.20", UA).await, 404);
    }
    assert_eq!(status(&app, "/", "203.0.113.20", UA).await, 404);
    app.scope(async || {
        let ban = Ban::query().first().await.unwrap().unwrap();
        assert_eq!(
            (ban.reason.as_str(), ban.matched_value.as_str()),
            ("not_found_flood", "404")
        );
    })
    .await;
}

#[tokio::test]
async fn escalation_and_store_details() {
    let app = app("escalation", |config| {
        config.escalation = vec![60, 600];
        config.store_details = true;
    });
    app.scope(async || {
        let guard = app.resolve::<ScannerGuard>().await;
        let mut offenses = Vec::new();
        for _ in 0..3 {
            let request = BanRequest {
                path: Some("wp-login.php?a=1".into()),
                ..BanRequest::new("203.0.113.30", "scanner_path", "wp-login*")
            };
            let ban = guard.ban(request).await.unwrap().unwrap();
            let seconds = ban.expires_at.as_second() - ban.banned_at.as_second();
            offenses.push((ban.offense, seconds));
            assert_eq!(ban.ip.as_deref().map(String::as_str), Some("203.0.113.30"));
            assert_eq!(
                ban.path.as_deref().map(String::as_str),
                Some("wp-login.php")
            );
            // The claim stops a second ban in the same burst; clear it for the next offense.
            laravel::cache::manager()
                .default_store()
                .unwrap()
                .forget(&format!("scanner-guard:banning:{}", ban.ip_hash))
                .await
                .unwrap();
        }
        assert_eq!(offenses, [(Some(1), 60), (Some(2), 600), (Some(3), 600)]);
        assert!(
            guard
                .ban(BanRequest::new("203.0.113.30", "manual", "x"))
                .await
                .unwrap()
                .is_some()
        );
    })
    .await;
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Vec<DenylistEntry>>>>);

impl DenylistSink for Recorder {
    fn name(&self) -> &str {
        "recorder"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(async move {
            self.0.lock().unwrap().push(entries.to_vec());
            Ok(())
        })
    }
}

#[tokio::test]
async fn sinks_get_static_entries_then_bans() {
    let app = app("sinks", |config| {
        config.ip_blocklist = vec!["198.51.100.0/24".into(), "nope".into()];
        config.sync_on_ban = false;
    });
    let recorder = Recorder::default();
    app.scope(async || {
        let guard = app.resolve::<ScannerGuard>().await;
        guard.add_sink(recorder.clone());
        guard
            .ban(BanRequest::new("203.0.113.40", "scanner_path", "x"))
            .await
            .unwrap();
        guard
            .ban(BanRequest::new("::ffff:203.0.113.41", "user agent!", "x"))
            .await
            .unwrap();
        assert!(guard.sync_denylist().await.unwrap().is_empty());
    })
    .await;
    let synced = recorder.0.lock().unwrap().pop().unwrap();
    let lines: Vec<(&str, &str, bool)> = synced
        .iter()
        .map(|e| (e.ip.as_str(), e.reason.as_str(), e.expires_at.is_some()))
        .collect();
    assert_eq!(
        lines,
        [
            ("198.51.100.0/24", "static", false),
            ("203.0.113.41", "useragent", true),
            ("203.0.113.40", "scanner_path", true),
        ]
    );
}

#[tokio::test]
async fn aggregate_folds_days_and_prunes() {
    let app = app("aggregate", |_| {});
    app.scope(async || {
        let day = |n: u64| Timestamp::now() - Duration::from_secs(n * 86_400);
        for (ago, reason) in [
            (3, "scanner_path"),
            (3, "scanner_path"),
            (3, "user_agent"),
            (200, "manual"),
        ] {
            create!(Ban {
                ip_hash: format!("h{ago}{reason}"),
                reason: reason.to_owned(),
                matched_value: "wp-login*".to_owned(),
                hit_count: 3,
                banned_at: day(ago),
                expires_at: day(ago) + Duration::from_secs(60),
                offense: None::<i32>,
                source: None::<String>,
                ip: None::<String>,
                path: None::<String>,
                host: None::<String>,
                reputation: None::<String>,
                reputation_details: None::<laravel::db::Json<serde_json::Value>>,
            })
            .await
            .unwrap();
        }
        let guard = app.resolve::<ScannerGuard>().await;
        assert_eq!(guard.aggregate_and_prune(false).await.unwrap(), 4);
        assert_eq!(Ban::query().count().await.unwrap(), 0);

        let stats = BanDailyStat::query().get().await.unwrap();
        assert_eq!(stats.len(), 2);
        let busy = stats.iter().find(|s| s.bans_count == 3).unwrap();
        assert_eq!(busy.hits_total, 9);
        assert_eq!(busy.reason_stats.as_ref().unwrap().0["scanner_path"], 2);
        assert_eq!(busy.top_matched_values.as_ref().unwrap().0["wp-login*"], 3);

        // Rows are gone: a second run keeps the counters.
        guard.aggregate_and_prune(false).await.unwrap();
        let again = BanDailyStat::query().get().await.unwrap();
        assert!(again.iter().any(|s| s.bans_count == 3));
    })
    .await;
}
