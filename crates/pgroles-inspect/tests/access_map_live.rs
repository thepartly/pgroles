//! Compares the access map with PostgreSQL's own answers, on made-up roles and
//! grants. Everything happens in one transaction that is rolled back.

use std::collections::BTreeSet;

use pgroles_core::access_map::{Access, AccessMap, GroupKind, Lens, Route, bits};
use pgroles_inspect::access_map::{read_access_map, read_access_map_on};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use sqlx::{Connection, PgConnection};

const PRIVILEGES: [&str; 7] = [
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
];

/// What pgroles says, one fact a line, in the words of `ask_postgres`.
fn ask_pgroles(map: &AccessMap) -> BTreeSet<String> {
    let mut map = map.clone();
    // A schema names only some of its creators, and other roles on the server
    // could take the places of ours.
    map.roles
        .retain(|role| role.superuser || ["map_", "pg_"].iter().any(|p| role.name.starts_with(p)));
    let access = Access::new(map);
    let view = access.view();
    let ours = |name: &str| name.starts_with("map_") || name == "public";
    let on_tables = PRIVILEGES.map(|name| (name, bits::of(name)));
    let on_others = [
        ("EXECUTE", bits::EXECUTE | bits::IN_TRIGGERS),
        ("AS_OWNER", bits::AS_OWNER),
        ("USAGE", bits::USAGE),
    ];
    let mut facts = BTreeSet::new();
    for (l, login) in view.logins.iter().enumerate() {
        let name = &login.name;
        if !ours(name) || login.superuser {
            continue;
        }
        let report = access.report(l, Lens::Access).expect("a login");
        for hands in report.hands {
            let is_itself = hands.route.set.is_none() && hands.via.is_none();
            if is_itself && ours(&hands.role) {
                facts.insert(format!("{name} hands out {}", hands.role));
            }
        }
        if login.could_be_superuser {
            facts.insert(format!("{name} could be a superuser"));
        }
        if login.switches_to_superuser {
            facts.insert(format!("{name} switches to a superuser"));
        }
        for (s, schema) in view.schemas.iter().enumerate() {
            let schema_name = schema.name.as_deref().unwrap_or("outside");
            if schema.name.as_deref().is_some_and(|name| !ours(name)) {
                continue;
            }
            let creators = schema.places.iter().filter(|place| place.future);
            let creators = creators.filter_map(|place| place.owner.as_ref());
            let everyone = creators.chain(&schema.other_creators.names);
            // Superusers create anywhere, and have their next tables on the map
            // only where they are likely to.
            for creator in everyone.filter(|name| name.starts_with("map_") && **name != SUPERUSER) {
                facts.insert(format!("anyone creates in {schema_name}: {creator}"));
            }
            let reach = login.reach.get(&s);
            if reach.is_some_and(|reach| reach.schema.control & bits::CREATES != 0) {
                facts.insert(format!("{name} creates in {schema_name}"));
            }
            if reach.is_some_and(|reach| reach.schema.control & bits::OWNS != 0) {
                facts.insert(format!("{name} owns {schema_name}"));
            }
            let whole = access.explain(l, s, None, Lens::Control);
            let whole = whole.expect("a schema").control;
            let is_itself = |route: &Option<Route>| {
                let route = route.as_ref();
                route.is_some_and(|route| route.set.is_none())
            };
            for (what, route) in [
                ("USAGE", &whole.grants_usage),
                ("CREATE", &whole.grants_create),
            ] {
                if is_itself(route) || is_itself(&whole.owns_schema) {
                    facts.insert(format!("{name} opens {schema_name} for {what}"));
                }
            }
            for (g, place) in schema.places.iter().enumerate() {
                let (lens, names) = match place.kind {
                    GroupKind::Tables => (Lens::Access, &on_tables[..]),
                    GroupKind::NewTables => (Lens::Future, &on_tables[..]),
                    // Some servers ship with views in the schema public.
                    GroupKind::Views | GroupKind::MaterializedViews | GroupKind::ForeignTables => {
                        continue;
                    }
                    _ => (Lens::Functions, &on_others[..]),
                };
                let cell = reach.map(|reach| reach.places[g]).unwrap_or_default();
                let why = access.explain(l, s, Some(g), lens).expect("a place");
                let reasons = why.reasons.iter().fold(0, |all, reason| all | reason.mask);
                assert_eq!(
                    reasons,
                    cell.now | cell.columns | cell.set,
                    "the reasons of {name} on {schema_name} {g} have to add up to its access"
                );
                let owns = why
                    .control
                    .owns
                    .iter()
                    .any(|owned| owned.route.set.is_none());
                // An owner can give anything, without a grant option.
                for grant in &why.control.grants {
                    if owns || place.future || grant.columns || grant.route.set.is_some() {
                        continue;
                    }
                    let passed = names.iter().filter(|(_, bit)| grant.mask & bit != 0);
                    // Whoever gets EXECUTE gets the owner's rights with it.
                    for (privilege, _) in passed.filter(|(name, _)| *name != "AS_OWNER") {
                        let is_ours =
                            |name: &&String| lens != Lens::Functions || name.starts_with("map_");
                        for object in place.names.iter().filter(is_ours) {
                            facts.insert(format!(
                                "{name} passes {privilege} {schema_name}.{object}"
                            ));
                        }
                    }
                }
                let tables = if place.future {
                    let creator = place.owner.as_deref().expect("a creator");
                    vec![format!("new by {creator}")]
                } else {
                    place.names.clone()
                };
                let is_ours = |table: &String| lens != Lens::Functions || table.starts_with("map_");
                for table in tables.into_iter().filter(is_ours) {
                    let at = format!("{schema_name}.{table}");
                    for &(privilege, bit) in names {
                        if cell.now & bit != 0 {
                            facts.insert(format!("{name} now {privilege} {at}"));
                        } else if cell.columns & bit != 0 {
                            facts.insert(format!("{name} columns {privilege} {at}"));
                        }
                        if cell.set & bit != 0 {
                            facts.insert(format!("{name} set {privilege} {at}"));
                        }
                        if !place.future && cell.could & bit != 0 {
                            facts.insert(format!("{name} could {privilege} {at}"));
                        }
                    }
                    if !place.future && owns {
                        facts.insert(format!("{name} owns {at}"));
                    }
                }
            }
        }
    }
    facts
}

async fn run(conn: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(conn)
        .await
        .unwrap_or_else(|error| panic!("{sql}: {error}"));
}

/// Whether a statement works. What it did is undone.
async fn works(conn: &mut PgConnection, sql: &str) -> bool {
    run(conn, "SAVEPOINT attempt").await;
    let worked = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&mut *conn)
        .await
        .is_ok();
    run(conn, "ROLLBACK TO attempt").await;
    worked
}

async fn facts(conn: &mut PgConnection, sql: &str) -> Vec<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_all(conn)
        .await
        .unwrap_or_else(|error| panic!("{sql}: {error}"))
}

/// What `CREATE` takes for each kind of function, before and after its name.
const FUNCTIONS: [(&str, &str); 5] = [
    ("FUNCTION", "RETURNS int LANGUAGE sql AS 'SELECT 1'"),
    (
        "FUNCTION",
        "RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'",
    ),
    ("PROCEDURE", "LANGUAGE sql AS 'SELECT 1'"),
    (
        "FUNCTION",
        "RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS 'BEGIN RETURN NEW; END'",
    ),
    (
        "FUNCTION",
        "RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'",
    ),
];

/// Gives a function an owner and grants by chance.
async fn share(conn: &mut PgConnection, dice: &mut StdRng, function: &str, privilege: &str) {
    let owner = dice.random_range(0..ROLES);
    run(conn, &format!("ALTER {function} OWNER TO map_{owner}")).await;
    if dice.random_bool(0.6) {
        run(conn, &format!("REVOKE ALL ON {function} FROM PUBLIC")).await;
    }
    if dice.random_bool(0.3) {
        run(conn, &format!("REVOKE ALL ON {function} FROM map_{owner}")).await;
    }
    for _ in 0..2 {
        let to = dice.random_range(0..ROLES);
        let option = if dice.random_bool(0.2) {
            "WITH GRANT OPTION"
        } else {
            ""
        };
        run(
            conn,
            &format!("GRANT {privilege} ON {function} TO map_{to} {option}"),
        )
        .await;
    }
}

/// Roles, memberships, schemas, tables and default privileges, all by chance.
async fn make_up(conn: &mut PgConnection, dice: &mut StdRng, has_options: bool) {
    let role = |dice: &mut StdRng| format!("map_{}", dice.random_range(0..ROLES));
    let grantee = |dice: &mut StdRng| match dice.random_range(0..12) {
        0 => "PUBLIC".to_string(),
        _ => role(dice),
    };
    for n in 0..ROLES {
        let login = if n % 2 == 0 { "LOGIN" } else { "NOLOGIN" };
        let inherit = if dice.random_bool(0.8) {
            "INHERIT"
        } else {
            "NOINHERIT"
        };
        let more = match n {
            13 => "SUPERUSER",
            4 | 5 => "CREATEROLE",
            _ => "",
        };
        run(
            conn,
            &format!("CREATE ROLE map_{n} {login} {inherit} {more}"),
        )
        .await;
    }
    for member in 0..ROLES {
        // Only towards higher numbers, as PostgreSQL refuses circles.
        for role in member + 1..ROLES {
            if !dice.random_bool(0.17) {
                continue;
            }
            let options = if has_options {
                format!(
                    "WITH INHERIT {}, SET {}, ADMIN {}",
                    dice.random_bool(0.7),
                    dice.random_bool(0.7),
                    dice.random_bool(0.3)
                )
            } else if dice.random_bool(0.3) {
                "WITH ADMIN OPTION".to_string()
            } else {
                String::new()
            };
            run(conn, &format!("GRANT map_{role} TO map_{member} {options}")).await;
        }
    }
    let reader = role(dice);
    run(conn, &format!("GRANT pg_read_all_data TO {reader}")).await;
    // From PostgreSQL 15 the schema public belongs to whoever owns the database,
    // through pg_database_owner. Before, everyone could create tables in it.
    let database_owner = role(dice);
    run(
        conn,
        &format!(
            "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO {database_owner}', \
             current_database()); END $$"
        ),
    )
    .await;
    if dice.random_bool(0.3) {
        run(conn, "REVOKE ALL ON SCHEMA public FROM PUBLIC").await;
    }
    for schema in ["map_a", "map_b", "map_c", "public"] {
        if schema != "public" {
            let owner = role(dice);
            run(
                conn,
                &format!("CREATE SCHEMA {schema} AUTHORIZATION {owner}"),
            )
            .await;
        }
        for _ in 0..5 {
            let to = grantee(dice);
            let what = ["USAGE", "USAGE", "CREATE, USAGE", "CREATE"][dice.random_range(0..4)];
            let option = if to != "PUBLIC" && dice.random_bool(0.3) {
                "WITH GRANT OPTION"
            } else {
                ""
            };
            run(
                conn,
                &format!("GRANT {what} ON SCHEMA {schema} TO {to} {option}"),
            )
            .await;
        }
        for table in 0..4 {
            let table = format!("{schema}.t{table}");
            run(conn, &format!("CREATE TABLE {table} (x int, y int)")).await;
            let owner = role(dice);
            run(conn, &format!("ALTER TABLE {table} OWNER TO {owner}")).await;
            for _ in 0..3 {
                let (to, what) = (grantee(dice), PRIVILEGES[dice.random_range(0..7)]);
                let option = if to != "PUBLIC" && dice.random_bool(0.2) {
                    "WITH GRANT OPTION"
                } else {
                    ""
                };
                run(conn, &format!("GRANT {what} ON {table} TO {to} {option}")).await;
            }
            let to = grantee(dice);
            let what = ["SELECT", "UPDATE"][dice.random_range(0..2)];
            run(conn, &format!("GRANT {what} (x) ON {table} TO {to}")).await;
            if dice.random_bool(0.3) {
                run(conn, &format!("REVOKE DELETE ON {table} FROM {owner}")).await;
            }
        }
        for (n, (kind, rest)) in FUNCTIONS.into_iter().enumerate() {
            let function = format!("{kind} {schema}.map_f{n}()");
            run(conn, &format!("CREATE {function} {rest}")).await;
            share(conn, dice, &function, "EXECUTE").await;
        }
        for _ in 0..3 {
            let (creator, to) = (role(dice), grantee(dice));
            let place = [String::new(), format!("IN SCHEMA {schema}")];
            let place = &place[dice.random_range(0..2)];
            let what = PRIVILEGES[dice.random_range(0..4)];
            run(
                conn,
                &format!(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {creator} {place} GRANT {what} ON TABLES TO {to}"
                ),
            )
            .await;
        }
    }
    for n in 0..2 {
        let wrapper = format!("FOREIGN DATA WRAPPER map_w{n}");
        run(conn, &format!("CREATE {wrapper}")).await;
        let to = grantee(dice);
        run(conn, &format!("GRANT USAGE ON {wrapper} TO {to}")).await;
        let server = format!("map_s{n}");
        run(conn, &format!("CREATE SERVER {server} {wrapper}")).await;
        run(
            conn,
            &format!("ALTER SERVER {server} OWNER TO {}", role(dice)),
        )
        .await;
        for _ in 0..2 {
            let to = grantee(dice);
            let option = if to != "PUBLIC" && dice.random_bool(0.5) {
                "WITH GRANT OPTION"
            } else {
                ""
            };
            run(
                conn,
                &format!("GRANT USAGE ON FOREIGN SERVER {server} TO {to} {option}"),
            )
            .await;
        }
    }
    let creator = role(dice);
    run(
        conn,
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {creator} REVOKE INSERT ON TABLES FROM {creator}"
        ),
    )
    .await;
}

const ROLES: usize = 16;
const SUPERUSER: &str = "map_13";

async fn ask_postgres(
    conn: &mut PgConnection,
    map: &AccessMap,
    has_options: bool,
) -> BTreeSet<String> {
    // The tables that the map says someone could create, created by them.
    for schema in &map.schemas {
        let name = &schema.name;
        if !name.starts_with("map_") && name != "public" {
            continue;
        }
        for new in &schema.future {
            let creator = &new.creator;
            run(
                conn,
                &format!(
                    "SET LOCAL ROLE \"{creator}\"; \
                     CREATE TABLE \"{name}\".\"new by {creator}\" (x int, y int); RESET ROLE"
                ),
            )
            .await;
        }
    }
    let set = if has_options { "SET" } else { "MEMBER" };
    let logins = "SELECT oid, rolname FROM pg_roles \
         WHERE rolname ~ '^map_' AND rolcanlogin AND NOT rolsuper";
    let tables = "SELECT c.oid, n.oid AS schema, n.nspname || '.' || c.relname AS name, c.relowner \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname ~ '^(map_|public$)' AND c.relkind = 'r'";
    // What is not a table: functions, foreign servers and wrappers. `EXECUTE` on
    // a function for event triggers allows nothing.
    let others = "SELECT 'f' AS kind, p.oid, n.oid AS schema, p.proowner AS owner, \
             n.nspname || '.' || p.proname || '()' AS name, \
             CASE WHEN p.prorettype = 'event_trigger'::regtype THEN '{}'::text[] \
                  WHEN p.prosecdef AND p.prorettype <> 'trigger'::regtype \
                  THEN ARRAY['EXECUTE', 'AS_OWNER'] ELSE ARRAY['EXECUTE'] END AS privileges \
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname ~ '^(map_|public$)' AND p.proname ~ '^map_' \
         UNION ALL SELECT 's', oid, NULL, srvowner, 'outside.' || srvname, ARRAY['USAGE'] \
         FROM pg_foreign_server WHERE srvname ~ '^map_' \
         UNION ALL SELECT 'w', oid, NULL, fdwowner, 'outside.' || fdwname, ARRAY['USAGE'] \
         FROM pg_foreign_data_wrapper WHERE fdwname ~ '^map_'";
    let reaches = "(o.schema IS NULL OR has_schema_privilege(a.oid, o.schema, 'USAGE'))";
    let uses = "CASE o.kind WHEN 'f' THEN has_function_privilege(a.oid, o.oid, 'EXECUTE') \
         WHEN 's' THEN has_server_privilege(a.oid, o.oid, 'USAGE') \
         ELSE has_foreign_data_wrapper_privilege(a.oid, o.oid, 'USAGE') END";
    let passes = uses
        .replace("'EXECUTE'", "'EXECUTE WITH GRANT OPTION'")
        .replace("'USAGE'", "'USAGE WITH GRANT OPTION'");
    let privileges = PRIVILEGES.join("','");
    let columns = "p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') \
         AND has_any_column_privilege(a.oid, t.oid, p)";
    let mut found = BTreeSet::new();
    for sql in [
        format!(
            "SELECT a.rolname || CASE WHEN has_table_privilege(a.oid, t.oid, p) THEN ' now ' \
             ELSE ' columns ' END || p || ' ' || t.name \
             FROM ({logins}) a, ({tables}) t, unnest(ARRAY['{privileges}']) p \
             WHERE has_schema_privilege(a.oid, t.schema, 'USAGE') \
             AND CASE WHEN has_table_privilege(a.oid, t.oid, p) THEN true \
                 WHEN {columns} THEN true ELSE false END"
        ),
        format!(
            "SELECT DISTINCT l.rolname || ' set ' || p || ' ' || t.name \
             FROM ({logins}) l JOIN pg_roles a ON a.oid <> l.oid AND NOT a.rolsuper \
             AND pg_has_role(l.oid, a.oid, '{set}'), \
             ({tables}) t, unnest(ARRAY['{privileges}']) p \
             WHERE has_schema_privilege(a.oid, t.schema, 'USAGE') \
             AND (has_table_privilege(a.oid, t.oid, p) OR ({columns}))"
        ),
        format!(
            "SELECT a.rolname || ' now ' || p || ' ' || o.name \
             FROM ({logins}) a, ({others}) o, unnest(o.privileges) p WHERE {reaches} AND {uses}"
        ),
        format!(
            "SELECT DISTINCT l.rolname || ' set ' || p || ' ' || o.name \
             FROM ({logins}) l JOIN pg_roles a ON a.oid <> l.oid AND NOT a.rolsuper \
             AND pg_has_role(l.oid, a.oid, '{set}'), ({others}) o, unnest(o.privileges) p \
             WHERE {reaches} AND {uses}"
        ),
        format!(
            "SELECT a.rolname || ' owns ' || o.name FROM ({logins}) a, ({others}) o \
             WHERE {reaches} AND pg_has_role(a.oid, o.owner, 'USAGE')"
        ),
        format!(
            "SELECT DISTINCT l.rolname || ' switches to a superuser' \
             FROM ({logins}) l JOIN pg_roles a ON a.rolsuper AND pg_has_role(l.oid, a.oid, '{set}')"
        ),
        format!(
            "SELECT a.rolname || ' owns ' || t.name FROM ({logins}) a, ({tables}) t \
             WHERE pg_has_role(a.oid, t.relowner, 'USAGE') AND t.name NOT LIKE '%.new by %' \
             AND has_schema_privilege(a.oid, t.schema, 'USAGE')"
        ),
        format!(
            "SELECT DISTINCT a.rolname || ' passes ' || p || ' ' || t.name \
             FROM ({logins}) a, ({tables}) t, unnest(ARRAY['{privileges}']) p \
             WHERE t.name NOT LIKE '%.new by %' AND has_schema_privilege(a.oid, t.schema, 'USAGE') \
             AND NOT pg_has_role(a.oid, t.relowner, 'USAGE') \
             AND has_table_privilege(a.oid, t.oid, p || ' WITH GRANT OPTION')"
        ),
        format!(
            "SELECT a.rolname || ' passes ' || o.privileges[1] || ' ' || o.name \
             FROM ({logins}) a, ({others}) o \
             WHERE o.privileges <> '{{}}' AND {reaches} \
             AND NOT pg_has_role(a.oid, o.owner, 'USAGE') AND {passes}"
        ),
        "SELECT 'anyone creates in ' || n.nspname || ': ' || a.rolname \
             FROM pg_roles a, pg_namespace n \
             WHERE n.nspname ~ '^(map_|public$)' AND a.rolname ~ '^map_' AND NOT a.rolsuper \
             AND has_schema_privilege(a.oid, n.oid, 'CREATE')"
            .to_string(),
        format!(
            "SELECT a.rolname || ' owns ' || n.nspname FROM ({logins}) a, pg_namespace n \
             WHERE n.nspname ~ '^(map_|public$)' AND pg_has_role(a.oid, n.nspowner, 'USAGE')"
        ),
        format!(
            "SELECT a.rolname || ' creates in ' || n.nspname FROM ({logins}) a, pg_namespace n \
             WHERE n.nspname ~ '^(map_|public$)' AND has_schema_privilege(a.oid, n.oid, 'CREATE')"
        ),
    ] {
        found.extend(facts(conn, &sql).await);
    }
    // Only trying tells who may hand out a role.
    run(conn, "CREATE ROLE newcomer").await;
    for login in facts(conn, &format!("SELECT rolname::text FROM ({logins}) l")).await {
        for role in (0..ROLES).map(|n| format!("map_{n}")) {
            let attempt = format!("SET LOCAL ROLE {login}; GRANT {role} TO newcomer");
            if role != login && works(conn, &attempt).await {
                found.insert(format!("{login} hands out {role}"));
            }
        }
    }
    for login in facts(conn, &format!("SELECT rolname::text FROM ({logins}) l")).await {
        for schema in ["map_a", "map_b", "map_c", "public"] {
            for what in ["USAGE", "CREATE"] {
                // Without a grant option this may only warn, so look at the result.
                run(conn, "SAVEPOINT opening").await;
                let grant =
                    format!("SET LOCAL ROLE {login}; GRANT {what} ON SCHEMA {schema} TO newcomer");
                let granted = format!(
                    "SELECT x.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) x \
                     WHERE n.nspname = '{schema}' AND x.grantee = 'newcomer'::regrole"
                );
                if works(conn, &grant).await {
                    run(conn, &format!("{grant}; RESET ROLE")).await;
                    if !facts(conn, &granted).await.is_empty() {
                        found.insert(format!("{login} opens {schema} for {what}"));
                    }
                }
                run(conn, "ROLLBACK TO opening").await;
            }
        }
        run(conn, "SAVEPOINT before").await;
        take_all_it_can(conn, &login, has_options).await;
        let actors = format!(
            "SELECT oid, rolsuper FROM pg_roles WHERE rolname = '{login}' \
             OR pg_has_role('{login}', oid, '{set}')"
        );
        found.extend(
            facts(
                conn,
                &format!(
                    "SELECT DISTINCT '{login} could ' || p || ' ' || t.name \
                     FROM ({actors}) a, ({tables}) t JOIN pg_namespace n ON n.oid = t.schema, \
                     unnest(ARRAY['{privileges}']) p \
                     WHERE NOT a.rolsuper AND t.name NOT LIKE '%.new by %' \
                     AND (has_schema_privilege(a.oid, n.oid, 'USAGE') \
                          OR EXISTS (SELECT FROM ({actors}) x WHERE NOT x.rolsuper \
                              AND has_schema_privilege(x.oid, n.oid, 'USAGE WITH GRANT OPTION'))) \
                     AND (has_table_privilege(a.oid, t.oid, p) OR ({columns}) \
                          OR pg_has_role(a.oid, t.relowner, 'USAGE')) \
                     UNION SELECT '{login} could ' || p || ' ' || o.name \
                     FROM ({actors}) a, ({others}) o LEFT JOIN pg_namespace n ON n.oid = o.schema, \
                     unnest(o.privileges) p WHERE NOT a.rolsuper \
                     AND ({reaches} OR EXISTS (SELECT FROM ({actors}) x WHERE NOT x.rolsuper \
                         AND has_schema_privilege(x.oid, n.oid, 'USAGE WITH GRANT OPTION'))) \
                     AND ({uses} OR pg_has_role(a.oid, o.owner, 'USAGE')) \
                     UNION SELECT '{login} could be a superuser' FROM ({actors}) a WHERE a.rolsuper"
                ),
            )
            .await,
        );
        run(conn, "ROLLBACK TO before").await;
    }
    found
}

/// Has a login give itself every role it can, until that leads to no more.
async fn take_all_it_can(conn: &mut PgConnection, login: &str, has_options: bool) {
    let (set, options) = if has_options {
        ("SET", "WITH INHERIT TRUE, SET TRUE")
    } else {
        ("MEMBER", "")
    };
    let mut taken = BTreeSet::new();
    loop {
        let before = taken.len();
        let actors = facts(
            conn,
            &format!(
                "SELECT rolname::text FROM pg_roles WHERE rolname ~ '^map_' AND NOT rolsuper \
                 AND (rolname = '{login}' OR pg_has_role('{login}', oid, '{set}'))"
            ),
        )
        .await;
        for actor in actors {
            let roles = (0..ROLES).map(|n| format!("map_{n}"));
            // Before PostgreSQL 16, CREATEROLE could give itself these as well.
            let own = ["pg_read_all_data", "pg_write_all_data"].map(String::from);
            for role in roles.chain(own) {
                if role == login || taken.contains(&role) {
                    continue;
                }
                let grant = format!("SET LOCAL ROLE {actor}; GRANT {role} TO {login} {options}");
                if works(conn, &grant).await {
                    run(conn, &format!("{grant}; RESET ROLE")).await;
                    taken.insert(role);
                }
            }
        }
        if taken.len() == before {
            return;
        }
    }
}

#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn the_access_map_agrees_with_postgresql() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let mut conn = PgConnection::connect(&url).await.expect("a connection");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&mut conn)
        .await
        .expect("a version");
    let has_options = version >= 160_000;
    let (mut said, mut told) = (BTreeSet::new(), 0);
    let mut passed = [false; 2];
    for seed in 0..40 {
        let mut dice = StdRng::seed_from_u64(seed);
        run(&mut conn, "BEGIN").await;
        make_up(&mut conn, &mut dice, has_options).await;
        let map = read_access_map_on(&mut conn).await.expect("the map");
        let ours = ask_pgroles(&map);
        let postgres = ask_postgres(&mut conn, &map, has_options).await;
        run(&mut conn, "ROLLBACK").await;
        let wrong: Vec<_> = ours.difference(&postgres).take(10).collect();
        let left_out: Vec<_> = postgres.difference(&ours).take(10).collect();
        assert!(
            wrong.is_empty() && left_out.is_empty(),
            "seed {seed}: wrong {wrong:#?}, left out {left_out:#?}"
        );
        for word in ["EXECUTE", "AS_OWNER", "USAGE"] {
            assert!(ours.iter().any(|fact| fact.contains(word)), "no {word}");
        }
        for word in ["EXECUTE", "USAGE"] {
            passed[usize::from(word == "USAGE")] |= ours
                .iter()
                .any(|fact| fact.contains(&format!(" passes {word} ")));
        }
        told += ours.len();
        said.extend(
            ours.iter()
                .filter_map(|fact| fact.split(' ').nth(1).map(str::to_string)),
        );
    }
    // Guards against comparing nothing with nothing.
    assert_eq!(passed, [true, true], "grant options on functions, servers");
    let kinds = [
        "columns", "could", "creates", "hands", "now", "opens", "owns", "passes", "set", "switches",
    ];
    assert_eq!(said, kinds.map(String::from).into());
    assert!(told > 1000, "only {told} facts");
}

/// Whoever is given a role may already have what the role lacks.
#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn handing_out_part_of_the_access_counts() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let mut conn = PgConnection::connect(&url).await.expect("a connection");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
        .fetch_one(&mut conn)
        .await
        .expect("a version");
    let mut left_out = Vec::new();
    let mut given = 0;
    for seed in 100..120 {
        let mut dice = StdRng::seed_from_u64(seed);
        run(&mut conn, "BEGIN").await;
        make_up(&mut conn, &mut dice, version >= 160_000).await;
        let access = Access::new(read_access_map_on(&mut conn).await.expect("the map"));
        let view = access.view();
        for (l, login) in view.logins.iter().enumerate() {
            if !login.name.starts_with("map_") || login.superuser {
                continue;
            }
            let report = access.report(l, Lens::Control).expect("a login");
            for hands in report.hands.iter().filter(|hands| {
                hands.route.set.is_none() && hands.via.is_none() && hands.role.starts_with("map_")
            }) {
                for recipient in (0..ROLES).map(|n| format!("map_{n}")) {
                    let reach = format!(
                        "SELECT n.nspname || '.' || c.relname FROM pg_class c \
                         JOIN pg_namespace n ON n.oid = c.relnamespace \
                         JOIN pg_roles r ON r.rolname = '{recipient}' AND NOT r.rolsuper \
                         WHERE c.relkind = 'r' AND n.nspname ~ '^map_' \
                         AND has_schema_privilege(r.oid, n.oid, 'USAGE') \
                         AND (has_table_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') \
                              OR has_any_column_privilege(r.oid, c.oid, 'SELECT, UPDATE')) \
                         UNION SELECT n.nspname || '.' || p.proname || '()' FROM pg_proc p \
                         JOIN pg_namespace n ON n.oid = p.pronamespace \
                         JOIN pg_roles r ON r.rolname = '{recipient}' AND NOT r.rolsuper \
                         WHERE n.nspname ~ '^map_' AND has_schema_privilege(r.oid, n.oid, 'USAGE') \
                         AND p.prorettype <> 'event_trigger'::regtype \
                         AND has_function_privilege(r.oid, p.oid, 'EXECUTE') \
                         UNION SELECT 'outside.' || s.srvname FROM pg_foreign_server s \
                         JOIN pg_roles r ON r.rolname = '{recipient}' AND NOT r.rolsuper \
                         WHERE s.srvname ~ '^map_' AND has_server_privilege(r.oid, s.oid, 'USAGE') \
                         UNION ALL SELECT n.nspname || '.' \
                         FROM pg_namespace n JOIN pg_roles r ON r.rolname = '{recipient}' \
                         WHERE NOT r.rolsuper AND n.nspname ~ '^map_' \
                         AND has_schema_privilege(r.oid, n.oid, 'CREATE')"
                    );
                    let before: BTreeSet<_> = facts(&mut conn, &reach).await.into_iter().collect();
                    run(&mut conn, "SAVEPOINT given").await;
                    let grant = format!(
                        "SET LOCAL ROLE {}; GRANT {} TO {recipient}; RESET ROLE",
                        login.name, hands.role
                    );
                    let worked = sqlx::raw_sql(sqlx::AssertSqlSafe(grant))
                        .execute(&mut conn)
                        .await
                        .is_ok();
                    let after = if worked {
                        facts(&mut conn, &reach).await
                    } else {
                        Vec::new()
                    };
                    run(&mut conn, "ROLLBACK TO given").await;
                    for object in after.iter().filter(|object| !before.contains(*object)) {
                        given += 1;
                        let (schema, name) = object.split_once('.').expect("a schema");
                        let schemas = &view.schemas;
                        let s = schemas
                            .iter()
                            .position(|s| s.name.as_deref().unwrap_or("outside") == schema);
                        let s = s.expect("it");
                        let place = schemas[s].places.iter().position(|place| {
                            !place.future && place.names.iter().any(|other| other == name)
                        });
                        let why = access.explain(l, s, place, Lens::Control).expect("a place");
                        // Without a table, it is about creating them.
                        if !why.control.hands.iter().any(|found| {
                            found.role == hands.role && (!name.is_empty() || found.creates)
                        }) {
                            left_out.push(format!(
                                "seed {seed}: {} gives {recipient} {object} with {}",
                                login.name, hands.role
                            ));
                        }
                    }
                }
            }
        }
        run(&mut conn, "ROLLBACK").await;
    }
    assert!(left_out.is_empty(), "{left_out:#?}");
    assert!(given > 100, "only {given} were given anything");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn anyone_who_may_connect_can_read_the_map() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let mut conn = PgConnection::connect(&url).await.expect("a connection");
    let expected = read_access_map(&mut conn).await.expect("the map");
    // Nothing but this session has the role, and it ends with the session.
    run(
        &mut conn,
        "BEGIN; CREATE ROLE map_nobody; SET LOCAL ROLE map_nobody",
    )
    .await;
    let mut found = read_access_map_on(&mut conn).await.expect("the map");
    run(&mut conn, "ROLLBACK").await;
    found.roles.retain(|role| role.name != "map_nobody");
    assert_eq!(found, expected);
}

#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn only_superusers_can_use_functions_for_event_triggers() {
    let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let mut conn = PgConnection::connect(&url).await.expect("connect");
    run(&mut conn, "BEGIN").await;
    for sql in [
        "CREATE ROLE map_event_owner LOGIN",
        "CREATE SCHEMA map_event AUTHORIZATION map_event_owner",
        "SET LOCAL ROLE map_event_owner",
        "CREATE FUNCTION map_event.f() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'",
        "RESET ROLE",
    ] {
        run(&mut conn, sql).await;
    }
    let create = "CREATE EVENT TRIGGER map_event ON ddl_command_end EXECUTE FUNCTION map_event.f()";
    assert!(works(&mut conn, create).await);
    let as_owner = format!("SET LOCAL ROLE map_event_owner; {create}");
    assert!(!works(&mut conn, &as_owner).await);
    run(&mut conn, "ROLLBACK").await;
}
