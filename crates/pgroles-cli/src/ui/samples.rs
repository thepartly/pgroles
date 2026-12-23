//! Made-up databases for `pgroles ui --demo`: one to read in a minute, and one
//! as large as the access map is meant for.

use std::collections::BTreeSet;

use pgroles_core::access_map::{
    AccessMap, GroupKind, MapGrant, MapMembership, MapRole, MapSchema, NewTables, ObjectGroup,
};

use super::database::Database;

const READ: &[&str] = &["SELECT"];
const WRITE: &[&str] = &["SELECT", "INSERT", "UPDATE"];
const CHANGE: &[&str] = &["SELECT", "INSERT", "UPDATE", "DELETE"];
const ALL: &[&str] = &[
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
];

pub fn databases() -> Vec<Database> {
    vec![
        Database::made_up("orders (small example)", small()),
        Database::made_up("warehouse (large example)", large()),
    ]
}

fn role(name: &str) -> MapRole {
    MapRole {
        name: name.to_string(),
        login: false,
        superuser: false,
        inherit: true,
        createrole: false,
        connect: true,
    }
}

fn login(name: &str) -> MapRole {
    MapRole {
        login: true,
        ..role(name)
    }
}

fn member(member: &str, role: &str) -> MapMembership {
    MapMembership {
        member: member.to_string(),
        role: role.to_string(),
        inherit: true,
        set: true,
        admin: false,
    }
}

/// A member that has to use `SET ROLE`.
fn stand_in(name: &str, role: &str) -> MapMembership {
    MapMembership {
        inherit: false,
        ..member(name, role)
    }
}

/// Someone who hands out a role without using it.
fn admin(name: &str, role: &str) -> MapMembership {
    MapMembership {
        inherit: false,
        set: false,
        admin: true,
        ..member(name, role)
    }
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(ToString::to_string).collect()
}

/// `PUBLIC` stands for the pseudo-role.
fn grantee(name: &str) -> Option<String> {
    (name != "PUBLIC").then(|| name.to_string())
}

fn grant(role: &str, privileges: &[&str]) -> MapGrant {
    MapGrant {
        role: grantee(role),
        privileges: set(privileges),
        grantable: BTreeSet::new(),
        columns: false,
    }
}

fn tables(owner: &str, names: &[&str], grants: &[(&str, &[&str])]) -> ObjectGroup {
    let mut all = vec![grant(owner, ALL)];
    all.extend(grants.iter().map(|(role, what)| grant(role, what)));
    ObjectGroup {
        kind: GroupKind::Tables,
        names: names.iter().map(ToString::to_string).collect(),
        owner: Some(owner.to_string()),
        grants: all,
        row_security: false,
        as_owner: false,
    }
}

/// `PUBLIC` has to be among the grants, though PostgreSQL adds it by itself.
fn functions(owner: &str, names: &[&str], callers: &[&str]) -> ObjectGroup {
    ObjectGroup {
        kind: GroupKind::Functions,
        grants: callers
            .iter()
            .chain([&owner])
            .map(|role| grant(role, &["EXECUTE"]))
            .collect(),
        ..tables(owner, names, &[])
    }
}

fn new_tables(creator: &str, grants: &[(&str, &[&str])]) -> NewTables {
    NewTables {
        creator: creator.to_string(),
        grants: tables(creator, &[], grants).grants,
    }
}

fn schema(name: &str, owner: &str, usage: &[&str], create: &[&str]) -> MapSchema {
    let holders = |names: &[&str]| names.iter().copied().chain([owner]).map(grantee).collect();
    MapSchema {
        name: name.to_string(),
        owner: Some(owner.to_string()),
        usage: holders(usage),
        create: holders(create),
        grantable_usage: Default::default(),
        grantable_create: Default::default(),
        groups: Vec::new(),
        future: Vec::new(),
    }
}

fn small() -> AccessMap {
    let mut roles: Vec<MapRole> = [
        "ana",
        "ben",
        "cleo",
        "dana",
        "legacy-importer",
        "orders-app",
        "orders-migrator",
        "reporting-job",
    ]
    .map(login)
    .into();
    roles.extend(
        [
            "billing-admin",
            "billing-viewer",
            "finance",
            "on-call",
            "orders-editor",
            "orders-owner",
            "orders-viewer",
            "pg_read_all_data",
        ]
        .map(role),
    );
    roles.push(MapRole {
        superuser: true,
        ..login("postgres")
    });
    roles.push(MapRole {
        createrole: true,
        ..login("pgroles")
    });
    roles.push(MapRole {
        connect: false,
        ..login("archive-job")
    });
    roles.sort_by(|a, b| a.name.cmp(&b.name));

    let mut memberships = vec![
        member("ana", "orders-viewer"),
        stand_in("ana", "on-call"),
        member("on-call", "orders-editor"),
        member("on-call", "billing-admin"),
        member("ben", "finance"),
        member("finance", "billing-viewer"),
        member("cleo", "orders-viewer"),
        admin("cleo", "orders-editor"),
        member("dana", "orders-editor"),
        member("dana", "finance"),
        member("legacy-importer", "orders-editor"),
        member("orders-app", "orders-editor"),
        member("orders-migrator", "orders-owner"),
        member("reporting-job", "pg_read_all_data"),
        member("orders-editor", "orders-viewer"),
        member("billing-admin", "billing-viewer"),
    ];
    memberships.extend(
        [
            "billing-admin",
            "billing-viewer",
            "finance",
            "on-call",
            "orders-editor",
            "orders-owner",
            "orders-viewer",
        ]
        .map(|role| admin("pgroles", role)),
    );

    let mut billing = schema("billing", "postgres", &["billing-viewer"], &[]);
    let mut cards = tables("postgres", &["cards"], &[("billing-admin", CHANGE)]);
    cards.grants.push(MapGrant {
        columns: true,
        ..grant("billing-viewer", READ)
    });
    billing.groups = vec![
        tables(
            "postgres",
            &["accounts", "payments"],
            &[("billing-viewer", READ), ("billing-admin", CHANGE)],
        ),
        cards,
    ];
    billing.future = vec![new_tables("postgres", &[])];

    let mut orders = schema("orders", "orders-owner", &["orders-viewer"], &[]);
    let viewer = ("orders-viewer", READ);
    orders.groups = vec![
        tables(
            "orders-owner",
            &["order_lines", "orders"],
            &[viewer, ("orders-editor", WRITE)],
        ),
        tables(
            "orders-owner",
            &["invoices"],
            &[viewer, ("orders-editor", CHANGE)],
        ),
        ObjectGroup {
            row_security: true,
            ..tables(
                "orders-owner",
                &["refunds"],
                &[
                    viewer,
                    ("orders-editor", WRITE),
                    ("reporting-job", &["UPDATE"]),
                ],
            )
        },
        ObjectGroup {
            kind: GroupKind::Views,
            ..tables("orders-owner", &["daily_totals"], &[viewer])
        },
    ];
    orders.groups.extend([
        functions("orders-owner", &["order_total(bigint)"], &["PUBLIC"]),
        ObjectGroup {
            as_owner: true,
            ..functions(
                "orders-owner",
                &["cancel_order(bigint)", "refund_order(bigint, numeric)"],
                &["orders-editor"],
            )
        },
        ObjectGroup {
            as_owner: true,
            ..functions("orders-owner", &["purge_drafts()"], &["PUBLIC"])
        },
        ObjectGroup {
            kind: GroupKind::TriggerFunctions,
            as_owner: true,
            ..functions("orders-owner", &["record_change()"], &[])
        },
    ]);
    orders.future = vec![new_tables(
        "orders-owner",
        &[viewer, ("orders-editor", WRITE)],
    )];

    let mut reference = schema("reference", "postgres", &["PUBLIC"], &["legacy-importer"]);
    let mut rates = tables("legacy-importer", &["fx_rates"], &[("PUBLIC", READ)]);
    rates.grants.push(MapGrant {
        grantable: set(READ),
        ..grant("finance", WRITE)
    });
    reference.groups = vec![
        tables("postgres", &["countries"], &[("PUBLIC", READ)]),
        rates,
        ObjectGroup {
            kind: GroupKind::ForeignTables,
            ..tables("postgres", &["suppliers"], &[("PUBLIC", READ)])
        },
    ];
    reference.future = vec![
        new_tables("legacy-importer", &[]),
        new_tables("postgres", &[("PUBLIC", READ)]),
    ];

    AccessMap {
        owner: Some("postgres".to_string()),
        server_version: 17,
        roles,
        memberships,
        schemas: vec![billing, orders, reference],
        servers: vec![
            ObjectGroup {
                kind: GroupKind::ForeignServers,
                grants: vec![
                    grant("postgres", &["USAGE"]),
                    grant("legacy-importer", &["USAGE"]),
                ],
                ..tables("postgres", &["suppliers_db"], &[])
            },
            ObjectGroup {
                kind: GroupKind::ForeignDataWrappers,
                grants: vec![grant("postgres", &["USAGE"])],
                ..tables("postgres", &["postgres_fdw"], &[])
            },
        ],
        vague: false,
        recorded: None,
    }
}

/// Numbers that look random and are the same on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self.0 * 48271 % 2_147_483_647;
        usize::try_from(self.0).unwrap_or_default() % sides
    }
}

const AREAS: [&str; 12] = [
    "orders",
    "billing",
    "catalog",
    "shipping",
    "support",
    "search",
    "identity",
    "pricing",
    "returns",
    "suppliers",
    "claims",
    "fleet",
];
const PARTS: [&str; 20] = [
    "api", "archive", "audit", "cache", "events", "exports", "imports", "jobs", "ledger", "limits",
    "links", "media", "notes", "outbox", "quotes", "rules", "staging", "stats", "tags", "views",
];
const NOUNS: [&str; 16] = [
    "account", "address", "batch", "change", "contact", "document", "entry", "item", "label",
    "message", "note", "part", "price", "record", "session", "state",
];
const PEOPLE: [&str; 20] = [
    "ada", "bo", "cam", "dee", "eli", "fay", "gus", "hana", "ivo", "jo", "kit", "lou", "max",
    "nia", "oli", "pia", "rae", "sam", "tea", "uma",
];

/// Hundreds of logins and schemas, and tens of thousands of tables.
fn large() -> AccessMap {
    let mut dice = Dice(7);
    let names: Vec<String> = AREAS
        .iter()
        .flat_map(|area| PARTS.iter().map(move |part| format!("{area}_{part}")))
        .collect();
    let many = |count: usize, prefix: &str| -> Vec<String> {
        (0..count)
            .map(|n| format!("{prefix}{}_{:02}", NOUNS[n % 16], n / 16 + 1))
            .collect()
    };
    let (mut roles, mut memberships, mut schemas) = (Vec::new(), Vec::new(), Vec::new());

    for (i, name) in names.iter().enumerate() {
        let (viewer, editor) = (format!("{name}-viewer"), format!("{name}-editor"));
        let owner = format!("{}-owner", AREAS[i / PARTS.len()]);
        let group = |names: Vec<String>, grants: &[(&str, &[&str])]| {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            tables(&owner, &names, grants)
        };
        let usual: [(&str, &[&str]); 2] = [(&viewer, READ), (&editor, CHANGE)];
        let mut made = schema(name, &owner, &[&viewer], &[]);
        made.groups
            .push(group(many(80 + dice.roll(45), ""), &usual));
        if i % 3 == 0 {
            let mut private = group(many(2 + dice.roll(4), "pii_"), &usual[1..]);
            private.grants.push(MapGrant {
                columns: true,
                ..grant(&viewer, READ)
            });
            made.groups.push(private);
        }
        if i % 4 == 0 {
            let logs = many(1 + dice.roll(3), "log_");
            let grants: [(&str, &[&str]); 2] = [(&viewer, READ), (&editor, &["SELECT", "INSERT"])];
            made.groups.push(group(logs, &grants));
        }
        let common = many(3 + dice.roll(8), "find_");
        let common: Vec<&str> = common.iter().map(String::as_str).collect();
        made.groups.push(functions(&owner, &common, &["PUBLIC"]));
        if i % 5 == 0 {
            made.groups.push(ObjectGroup {
                as_owner: true,
                ..functions(&owner, &["rebuild_totals()"], &[&editor])
            });
        }
        // Some schemas were set up without default privileges.
        let defaults = if i % 7 == 3 { &[][..] } else { &usual[..] };
        made.future.push(new_tables(&owner, defaults));
        schemas.push(made);

        roles.extend([role(&viewer), role(&editor)]);
        memberships.push(member(&editor, &viewer));
        if i % 3 != 1 {
            let app = format!("{name}-app");
            memberships.push(member(&app, &editor));
            for _ in 0..dice.roll(4) {
                let other = &names[dice.roll(names.len())];
                memberships.push(member(&app, &format!("{other}-viewer")));
            }
            roles.push(login(&app));
        }
    }
    for (a, area) in AREAS.iter().enumerate() {
        let (team, on_call) = (format!("team-{area}"), format!("{area}-on-call"));
        let (owner, migrator) = (format!("{area}-owner"), format!("{area}-migrator"));
        roles.extend([role(&team), role(&on_call), role(&owner), login(&migrator)]);
        memberships.push(member(&migrator, &owner));
        for part in PARTS {
            memberships.push(member(&team, &format!("{area}_{part}-viewer")));
            memberships.push(member(&on_call, &format!("{area}_{part}-editor")));
        }
        for n in 0..11 {
            let person = format!("{}.{area}", PEOPLE[(a * 5 + n) % PEOPLE.len()]);
            roles.push(login(&person));
            memberships.push(member(&person, &team));
            if n < 4 {
                memberships.push(stand_in(&person, &on_call));
            }
            // The lead of each team hands out what the team uses.
            if n == 0 {
                memberships.push(admin(&person, &on_call));
            }
        }
    }
    for reader in ["warehouse-export", "backup", "old-etl"] {
        roles.push(login(reader));
        memberships.push(member(reader, "pg_read_all_data"));
    }
    memberships.push(member("old-etl", "pg_write_all_data"));
    roles.extend([role("pg_read_all_data"), role("pg_write_all_data")]);
    roles.push(MapRole {
        superuser: true,
        ..login("postgres")
    });
    // Two memberships by chance in the same role would be one in PostgreSQL.
    memberships
        .sort_by(|a, b| (&a.member, &a.role, a.inherit).cmp(&(&b.member, &b.role, b.inherit)));
    memberships.dedup_by(|again, kept| {
        let is_same = again.member == kept.member && again.role == kept.role;
        if is_same {
            kept.inherit |= again.inherit;
            kept.set |= again.set;
            kept.admin |= again.admin;
        }
        is_same
    });
    roles.sort_by(|a: &MapRole, b: &MapRole| a.name.cmp(&b.name));
    schemas.sort_by(|a: &MapSchema, b: &MapSchema| a.name.cmp(&b.name));
    AccessMap {
        owner: Some("postgres".to_string()),
        server_version: 17,
        roles,
        memberships,
        schemas,
        servers: Vec::new(),
        vague: false,
        recorded: None,
    }
}
