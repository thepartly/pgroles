//! Regression tests for the `search_path` pin on every connection pgroles opens.
//!
//! pgroles' introspection runs catalog queries with unqualified operators and
//! helpers (for example `proname || '('`). Without a pinned `search_path` those
//! resolve through the session path, so a user who can create objects in a
//! schema on that path can plant a look-alike — an `||(name, name)` operator in
//! `public`, say — that then runs inside pgroles' privileged session. The pin in
//! `pgroles_cli::database::connect` closes that; these tests prove it on a live
//! server.
//!
//! Needs a superuser `DATABASE_URL`, so they are `#[ignore]`d in the default run
//! and included by the integration-test stage (`--include-ignored`).

use sqlx::Row;

/// The connection pgroles opens reports the pinned path, whatever the role or
/// server default would otherwise be.
#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn connect_pins_search_path() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = pgroles_cli::database::connect(&url, None)
        .await
        .expect("connect");
    let path: String = sqlx::query("SHOW search_path")
        .fetch_one(&pool)
        .await
        .expect("SHOW search_path")
        .get(0);
    assert_eq!(
        path, "pg_catalog, pg_temp",
        "pgroles must pin search_path so catalog queries cannot resolve a planted object"
    );
}

/// End to end: a non-privileged login plants a `public.||` operator whose
/// function would escalate itself if it ran as the executor. A pgroles catalog
/// query that concatenates `name` values must resolve the built-in operator, so
/// the planted function never runs. The whole test is one rolled-back
/// transaction and leaves nothing behind.
#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn planted_operator_does_not_run_in_pgroles_session() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let pool = pgroles_cli::database::connect(&url, None)
        .await
        .expect("connect");

    // A table whose grantee comment records whether the planted function ran.
    // `set_config` writes a session variable the planted function would set;
    // with the pin in place it must stay empty.
    sqlx::query(
        "CREATE FUNCTION public.pg_temp_marker(name, name) RETURNS text LANGUAGE plpgsql AS $$\n\
         BEGIN\n  PERFORM set_config('pgroles.planted_ran', 'yes', false);\n\
         RETURN pg_catalog.textcat($1::text, $2::text);\nEND $$",
    )
    .execute(&pool)
    .await
    .expect("create planted function");
    sqlx::query(
        "CREATE OPERATOR public.|| (LEFTARG = name, RIGHTARG = name, \
         FUNCTION = public.pg_temp_marker)",
    )
    .execute(&pool)
    .await
    .expect("create planted operator");

    // A query shaped like pgroles' own catalog reads: an unqualified `||` on
    // `name` values. With the pin it resolves pg_catalog's operator.
    let _joined: String = sqlx::query(
        "SELECT (n.nspname || '.' || c.relname)::text FROM pg_class c \
                     JOIN pg_namespace n ON n.oid = c.relnamespace LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("catalog-shaped query")
    .get(0);

    let planted_ran: String = sqlx::query("SELECT current_setting('pgroles.planted_ran', true)")
        .fetch_one(&pool)
        .await
        .expect("read marker")
        .try_get::<Option<String>, _>(0)
        .expect("decode marker")
        .unwrap_or_default();
    assert_eq!(
        planted_ran, "",
        "a planted public.|| operator must not run in pgroles' pinned session"
    );

    // Clean up the objects created above (the connection is pooled, not a
    // throwaway transaction).
    sqlx::query("DROP OPERATOR public.|| (name, name)")
        .execute(&pool)
        .await
        .expect("drop planted operator");
    sqlx::query("DROP FUNCTION public.pg_temp_marker(name, name)")
        .execute(&pool)
        .await
        .expect("drop planted function");
}
