use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("scanner_guard_bans", |table| {
            table.id();
            table.string("ip_hash").length(64).index();
            table.string("reason").length(30);
            table.string("matched_value");
            table.big_integer("hit_count");
            table.timestamp("banned_at");
            table.timestamp("expires_at").index();
            table.integer("offense").nullable();
            table.string("source").length(100).nullable().index();
            // Encrypted, store_details only.
            table.text("ip").nullable();
            table.text("path").nullable();
            table.string("host").nullable().index();
            table.string("reputation").length(12).nullable().index();
            table.json("reputation_details").nullable();
        })
        .await?;

    tx.schema()
        .create("scanner_guard_ban_daily_stats", |table| {
            table.id();
            table.date("date").unique();
            table.big_integer("bans_count").default(0);
            table.big_integer("hits_total").default(0);
            table.json("reason_stats").nullable();
            table.json("top_matched_values").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("scanner_guard_blocklist", |table| {
            table.id();
            table.string("kind").length(20);
            table.string("value");
            table.string("note").nullable();
            table.timestamps();
            table.unique(["kind", "value"]);
        })
        .await?;
    Ok(())
}
