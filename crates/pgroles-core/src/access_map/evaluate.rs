//! PostgreSQL's rules, applied to an [`AccessMap`].
//!
//! A role uses what it inherits, uses the rest after `SET ROLE`, and needs
//! `USAGE` on the schema as the same role that holds the privilege.
//!
//! Roles are numbered here, and [`PUBLIC`] is one of them. A place is a group of
//! objects, or the tables that someone creates next, and has a number within its
//! schema. Foreign servers and wrappers are the places of one more schema, which
//! everyone may use.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;

use super::{AccessMap, GroupKind, MapGrant, MapMembership, MapSchema, ObjectGroup, Recorded};

/// The bits of a mask, for privileges and for control.
pub mod bits {
    pub const SELECT: u16 = 1;
    pub const INSERT: u16 = 2;
    pub const UPDATE: u16 = 4;
    pub const DELETE: u16 = 8;
    pub const TRUNCATE: u16 = 16;
    pub const REFERENCES: u16 = 32;
    pub const TRIGGER: u16 = 64;
    pub const MAINTAIN: u16 = 128;
    /// Can call the function or procedure.
    pub const EXECUTE: u16 = 256;
    /// Can call it, and it runs with the rights of its owner.
    pub const AS_OWNER: u16 = 512;
    /// Can add triggers that run the function.
    pub const IN_TRIGGERS: u16 = 1024;
    /// Can use the foreign server, or create servers with the wrapper.
    pub const USAGE: u16 = 2048;
    pub const ANY_TABLE_USE: u16 = 255;

    /// Can create tables in the schema.
    pub const CREATES: u16 = 1;
    /// Can give others access.
    pub const HANDS_OUT: u16 = 2;
    pub const OWNS: u16 = 4;

    pub fn of(privilege: &str) -> u16 {
        match privilege {
            "SELECT" => SELECT,
            "INSERT" => INSERT,
            "UPDATE" => UPDATE,
            "DELETE" => DELETE,
            "TRUNCATE" => TRUNCATE,
            "REFERENCES" => REFERENCES,
            "TRIGGER" => TRIGGER,
            "MAINTAIN" => MAINTAIN,
            "EXECUTE" => EXECUTE,
            "USAGE" => USAGE,
            _ => 0,
        }
    }
}

type RoleId = usize;
const PUBLIC: RoleId = 0;

/// Roles whose access PostgreSQL defines, on every table.
const PREDEFINED: [(&str, u16); 3] = [
    ("pg_read_all_data", bits::SELECT),
    (
        "pg_write_all_data",
        bits::INSERT | bits::UPDATE | bits::DELETE,
    ),
    ("pg_maintain", bits::MAINTAIN),
];

/// What the map is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lens {
    /// Using the tables that are there.
    Access,
    /// Owning them, or giving others access.
    Control,
    /// Using the next table that is created.
    Future,
    /// Calling the functions, and using the foreign servers.
    Functions,
}

impl GroupKind {
    fn is_shown_by(self, lens: Lens) -> bool {
        match self {
            Self::Tables | Self::Views | Self::MaterializedViews | Self::ForeignTables => {
                matches!(lens, Lens::Access | Lens::Control)
            }
            Self::Functions
            | Self::Procedures
            | Self::TriggerFunctions
            | Self::ForeignServers
            | Self::ForeignDataWrappers => matches!(lens, Lens::Functions | Lens::Control),
            Self::EventTriggerFunctions => lens == Lens::Control,
            Self::NewTables => lens == Lens::Future,
        }
    }

    fn is_table(self) -> bool {
        self.is_shown_by(Lens::Access) || self == Self::NewTables
    }

    /// All that anyone can do with it.
    fn uses(self, as_owner: bool) -> u16 {
        match self {
            Self::TriggerFunctions => bits::IN_TRIGGERS,
            Self::EventTriggerFunctions => 0,
            Self::Functions | Self::Procedures if as_owner => bits::EXECUTE | bits::AS_OWNER,
            Self::Functions | Self::Procedures => bits::EXECUTE,
            Self::ForeignServers | Self::ForeignDataWrappers => bits::USAGE,
            _ => bits::ANY_TABLE_USE,
        }
    }
}

/// How a role comes to hold a privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonKind {
    Grant,
    Owner,
    Public,
    Predefined,
    /// A grant on some columns.
    Columns,
}

/// What a role holds in one place by itself, before anything it inherits.
struct Hold {
    schema: usize,
    place: usize,
    mask: u16,
    grantable: u16,
    owns: bool,
    kind: ReasonKind,
}

#[derive(Clone, Copy, Default)]
struct SchemaHold {
    schema: usize,
    usage: bool,
    create: bool,
    grantable_usage: bool,
    grantable_create: bool,
    owns: bool,
}

/// What some roles hold together in one place.
#[derive(Clone, Copy, Default)]
struct Held {
    mask: u16,
    columns: u16,
    grantable: u16,
    owns: bool,
}

#[derive(Default)]
struct HeldInSchema {
    usage: bool,
    create: bool,
    grantable_usage: bool,
    grantable_create: bool,
    owns: bool,
    places: Vec<Held>,
}

/// By schema.
type Holdings = BTreeMap<usize, HeldInSchema>;
/// Roles in the order they were reached, each with the way to it.
type Paths = Vec<(RoleId, Vec<RoleId>)>;

struct Membership {
    role: RoleId,
    inherit: bool,
    set: bool,
    admin: bool,
}

/// How a login can hand out a role.
#[derive(Clone)]
struct Handing {
    role: RoleId,
    /// From the role that hands it out to the one that may.
    path: Vec<RoleId>,
    /// Who holds `ADMIN` on it. `None` when `CREATEROLE` is enough.
    holder: Option<RoleId>,
    /// The role to switch to first, and the way to it.
    set: Option<RoleId>,
    way: Vec<RoleId>,
    /// The role it would have to give itself first.
    via: Option<RoleId>,
    /// It can only give this to others.
    others: bool,
}

/// Every way to one role. Without `set`, no `SET ROLE` is needed.
struct Way {
    role: RoleId,
    path: Vec<RoleId>,
    set: Option<RoleId>,
    acts_as: RoleId,
}

/// What a login can do in one place. In a map it is a list of numbers, in this
/// order, as there can be a hundred thousand of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cell {
    /// Privileges it uses as itself.
    pub now: u16,
    /// The same, on some columns.
    pub columns: u16,
    /// Privileges after `SET ROLE`.
    pub set: u16,
    /// Privileges it could have by giving itself access.
    pub could: u16,
    /// `CREATES`, `HANDS_OUT` and `OWNS`, as itself and after `SET ROLE`.
    pub control: u16,
    pub control_set: u16,
    /// Privileges it holds but can't use, without `USAGE` on the schema.
    blocked: u16,
}

impl Serialize for Cell {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            now,
            columns,
            set,
            could,
            control,
            control_set,
            blocked: _,
        } = *self;
        [now, columns, set, could, control, control_set].serialize(serializer)
    }
}

/// What a login can do in one schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Reach {
    /// Control over the schema itself, which it can have without any tables.
    pub schema: Cell,
    pub places: Vec<Cell>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginView {
    pub name: String,
    pub superuser: bool,
    pub switches_to_superuser: bool,
    /// It could give itself a superuser's role.
    pub could_be_superuser: bool,
    /// By the number of the schema. Those out of reach are left out.
    pub reach: BTreeMap<usize, Reach>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaceView {
    #[serde(rename = "type")]
    pub kind: GroupKind,
    pub names: Vec<String>,
    /// How many objects it stands for.
    pub count: usize,
    pub owner: Option<String>,
    /// It stands for the next table that the owner creates.
    pub future: bool,
    pub row_security: bool,
    /// It runs with the rights of its owner.
    pub as_owner: bool,
    /// The privileges that there can be on it.
    pub uses: u16,
    pub grants: Vec<MapGrant>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchemaView {
    /// `None` for what is in no schema: foreign servers and wrappers.
    pub name: Option<String>,
    pub owner: Option<String>,
    /// Who can create tables in it. `None` is `PUBLIC`.
    pub create: BTreeSet<Option<String>>,
    pub places: Vec<PlaceView>,
    #[serde(rename = "otherCreators")]
    pub other_creators: OtherCreators,
}

/// Roles that can create tables in a schema but have no place for their next
/// one. No default privileges apply to them, so only the creator gets a grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OtherCreators {
    pub count: usize,
    /// The first of them. Where `PUBLIC` can create there may be hundreds.
    pub names: Vec<String>,
}

const NAMED_CREATORS: usize = 20;

/// Everything that a map of all logins and schemas shows.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessView {
    pub vague: bool,
    pub recorded: Option<Recorded>,
    pub logins: Vec<LoginView>,
    /// Logins that may not connect to this database.
    pub shut_out: Vec<String>,
    pub schemas: Vec<SchemaView>,
    pub memberships: Vec<MapMembership>,
}

/// The roles from a login to the one that holds something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    pub path: Vec<String>,
    /// The role it has to `SET ROLE` to first.
    pub set: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason {
    #[serde(flatten)]
    pub route: Route,
    pub kind: ReasonKind,
    pub mask: u16,
    pub places: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Owned {
    #[serde(flatten)]
    pub route: Route,
    pub places: Vec<usize>,
}

/// Privileges that it can give others through a grant option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grantable {
    #[serde(flatten)]
    pub route: Route,
    pub mask: u16,
    /// Whether this covers only some columns.
    pub columns: bool,
    /// Where it can give all of `mask`.
    pub places: Vec<usize>,
}

/// What whoever is given a role must have already for it to give access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Needs {
    Nothing,
    /// The role has privileges on what is there, but no `USAGE` on the schema.
    Usage,
    /// The role has `USAGE` on the schema, but no privileges on what is there.
    Privileges,
}

/// A role that a login can give to others, and to itself unless `others`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandsOut {
    pub role: String,
    /// `path` leads to who may hand the role out.
    #[serde(flatten)]
    pub route: Route,
    /// `ADMIN` is not needed: `CREATEROLE` is enough before PostgreSQL 16.
    pub createrole: bool,
    /// The role it would have to give itself first.
    pub via: Option<String>,
    pub others: bool,
    /// Whether it lets them create tables in the schema that was asked about.
    pub creates: bool,
    /// For what is in that schema. `None` when it gives no access to it.
    pub needs: Option<Needs>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Control {
    pub owns: Vec<Owned>,
    pub owns_schema: Option<Route>,
    pub creates: Option<Route>,
    /// Who it can let use the schema, or create in it, through a grant option.
    pub grants_usage: Option<Route>,
    pub grants_create: Option<Route>,
    pub grants: Vec<Grantable>,
    pub hands: Vec<HandsOut>,
}

/// Why a login has what it has in a schema, or in one place of it.
#[derive(Debug, Clone, Serialize)]
pub struct PlaceReport {
    pub reasons: Vec<Reason>,
    pub control: Control,
    /// It holds privileges that it can't use without `USAGE` on the schema.
    pub blocked: bool,
    /// A superuser that it can switch to.
    pub superuser: Option<String>,
}

/// All that a login has.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginReport {
    pub owns_database: bool,
    pub hands: Vec<HandsOut>,
    /// By the number of the schema.
    pub reasons: BTreeMap<usize, Vec<Reason>>,
}

/// An [`AccessMap`] with what follows from it.
pub struct Access {
    map: AccessMap,
    /// The schemas after these are not real ones.
    named_schemas: usize,
    names: Vec<String>,
    superuser: Vec<bool>,
    createrole: Vec<bool>,
    parents: Vec<Vec<Membership>>,
    /// What the places of each schema are.
    kinds: Vec<Vec<GroupKind>>,
    /// All that anyone can do with each of them.
    uses: Vec<Vec<u16>>,
    holds: Vec<Vec<Hold>>,
    schema_holds: Vec<Vec<SchemaHold>>,
    /// What each role uses without doing anything: itself, then what it
    /// inherits, then what everyone has.
    inherited: Vec<Paths>,
    /// The other roles it can `SET ROLE` to.
    switchable: Vec<Paths>,
    /// Every role it is in, whatever the options.
    above: Vec<BTreeSet<RoleId>>,
    /// What each role can do as itself, and without what everyone can.
    own: Vec<Holdings>,
    given: Vec<Holdings>,
    /// Who could be given a role to complete their access, by schema: those
    /// with `USAGE` as themselves, and by place those with only privileges.
    users: Vec<Vec<RoleId>>,
    shut_out: Vec<Vec<Vec<RoleId>>>,
    login_ids: Vec<RoleId>,
    logins: Vec<LoginView>,
}

fn mask_of(privileges: &BTreeSet<String>, uses: u16) -> u16 {
    let mask = privileges
        .iter()
        .fold(0, |mask, privilege| mask | bits::of(privilege));
    if mask & bits::EXECUTE != 0 {
        // The one privilege that a function has allows all there is to do.
        uses
    } else {
        mask & uses
    }
}

/// The schema that the foreign servers and wrappers are taken to be in.
fn outside_schemas(servers: Vec<ObjectGroup>) -> MapSchema {
    MapSchema {
        name: String::new(),
        owner: None,
        usage: BTreeSet::from([None]),
        create: BTreeSet::new(),
        grantable_usage: BTreeSet::new(),
        grantable_create: BTreeSet::new(),
        groups: servers,
        future: Vec::new(),
    }
}

impl Access {
    pub fn new(mut map: AccessMap) -> Self {
        let named_schemas = map.schemas.len();
        if !map.servers.is_empty() {
            let servers = std::mem::take(&mut map.servers);
            map.schemas.push(outside_schemas(servers));
        }
        // Every name counts, as a review file has roles it doesn't describe.
        let mut names = vec!["PUBLIC".to_string()];
        let mut ids: HashMap<String, RoleId> = HashMap::new();
        let mut id_of = |name: &str| {
            *ids.entry(name.to_string()).or_insert_with(|| {
                names.push(name.to_string());
                names.len() - 1
            })
        };
        let role_ids: Vec<RoleId> = map.roles.iter().map(|role| id_of(&role.name)).collect();
        let edges: Vec<(RoleId, Membership)> = map
            .memberships
            .iter()
            .map(|edge| {
                let membership = Membership {
                    role: id_of(&edge.role),
                    inherit: edge.inherit,
                    set: edge.set,
                    admin: edge.admin,
                };
                (id_of(&edge.member), membership)
            })
            .collect();

        let mut holds: Vec<(RoleId, Hold)> = Vec::new();
        let mut schema_holds: Vec<(RoleId, SchemaHold)> = Vec::new();
        let (mut kinds, mut all_uses) = (Vec::new(), Vec::new());
        for (s, schema) in map.schemas.iter().enumerate() {
            let at = SchemaHold {
                schema: s,
                ..SchemaHold::default()
            };
            let mut id_or_public =
                |role: &Option<String>| role.as_deref().map_or(PUBLIC, &mut id_of);
            for role in &schema.usage {
                schema_holds.push((id_or_public(role), SchemaHold { usage: true, ..at }));
            }
            for role in &schema.create {
                schema_holds.push((id_or_public(role), SchemaHold { create: true, ..at }));
            }
            for role in &schema.grantable_usage {
                let hold = SchemaHold {
                    grantable_usage: true,
                    ..at
                };
                schema_holds.push((id_of(role), hold));
            }
            for role in &schema.grantable_create {
                let hold = SchemaHold {
                    grantable_create: true,
                    ..at
                };
                schema_holds.push((id_of(role), hold));
            }
            if let Some(owner) = &schema.owner {
                schema_holds.push((id_of(owner), SchemaHold { owns: true, ..at }));
            }
            for role in ["pg_read_all_data", "pg_write_all_data"] {
                schema_holds.push((id_of(role), SchemaHold { usage: true, ..at }));
            }
            let places = schema
                .groups
                .iter()
                .map(|group| {
                    let uses = group.kind.uses(group.as_owner);
                    (group.kind, uses, group.owner.as_deref(), &group.grants)
                })
                .chain(schema.future.iter().map(|new| {
                    let kind = GroupKind::NewTables;
                    (
                        kind,
                        kind.uses(false),
                        Some(new.creator.as_str()),
                        &new.grants,
                    )
                }));
            for (place, (kind, uses, owner, grants)) in places.enumerate() {
                let nothing = Hold {
                    schema: s,
                    place,
                    mask: 0,
                    grantable: 0,
                    owns: false,
                    kind: ReasonKind::Owner,
                };
                if let Some(owner) = owner {
                    let hold = Hold {
                        owns: true,
                        ..nothing
                    };
                    holds.push((id_of(owner), hold));
                }
                for grant in grants {
                    let kind = match grant.role.as_deref() {
                        _ if grant.columns => ReasonKind::Columns,
                        None => ReasonKind::Public,
                        role if role == owner => ReasonKind::Owner,
                        Some(_) => ReasonKind::Grant,
                    };
                    let hold = Hold {
                        mask: mask_of(&grant.privileges, uses),
                        grantable: mask_of(&grant.grantable, uses),
                        kind,
                        ..nothing
                    };
                    holds.push((grant.role.as_deref().map_or(PUBLIC, &mut id_of), hold));
                }
                if !kind.is_table() {
                    continue;
                }
                for (role, mask) in PREDEFINED {
                    let hold = Hold {
                        mask,
                        kind: ReasonKind::Predefined,
                        ..nothing
                    };
                    holds.push((id_of(role), hold));
                }
            }
            let groups = schema.groups.iter().map(|group| group.kind);
            let future = schema.future.iter().map(|_| GroupKind::NewTables);
            kinds.push(groups.chain(future).collect());
            let groups = schema.groups.iter();
            let groups = groups.map(|group| group.kind.uses(group.as_owner));
            let future = schema.future.iter().map(|_| bits::ANY_TABLE_USE);
            all_uses.push(groups.chain(future).collect());
        }

        fn by_role<T>(count: usize, rows: Vec<(RoleId, T)>) -> Vec<Vec<T>> {
            let mut found: Vec<Vec<T>> = (0..count).map(|_| Vec::new()).collect();
            for (role, row) in rows {
                found[role].push(row);
            }
            found
        }
        let count = names.len();
        let (mut superuser, mut createrole) = (vec![false; count], vec![false; count]);
        for (role, &id) in map.roles.iter().zip(&role_ids) {
            superuser[id] = role.superuser;
            createrole[id] = role.createrole;
        }
        let login_ids = map
            .roles
            .iter()
            .zip(&role_ids)
            .filter(|(role, _)| role.login && role.connect)
            .map(|(_, &id)| id)
            .collect();
        let mut access = Self {
            names,
            superuser,
            createrole,
            parents: by_role(count, edges),
            kinds,
            uses: all_uses,
            named_schemas,
            holds: by_role(count, holds),
            schema_holds: by_role(count, schema_holds),
            inherited: Vec::new(),
            switchable: Vec::new(),
            above: Vec::new(),
            own: Vec::new(),
            given: Vec::new(),
            users: Vec::new(),
            shut_out: Vec::new(),
            login_ids,
            logins: Vec::new(),
            map,
        };
        for role in 0..count {
            let mut inherited = access.follow(role, |edge| edge.inherit);
            let mut switchable = access.follow(role, |edge| edge.set);
            switchable.remove(0);
            let above = access.follow(role, |_| true);
            let held = |access: &Self| access.gather(inherited.iter().map(|&(role, _)| role));
            access.given.push(held(&access));
            inherited.push((PUBLIC, vec![role]));
            access
                .own
                .push(access.gather(inherited.iter().map(|&(role, _)| role)));
            access.inherited.push(inherited);
            access.switchable.push(switchable);
            access
                .above
                .push(above.into_iter().map(|(role, _)| role).collect());
        }
        access.find_recipients();
        access.logins = access
            .login_ids
            .iter()
            .map(|&login| access.measure(login))
            .collect();
        access
    }

    /// Follows some memberships, nearest first, starting with the role itself.
    fn follow(&self, start: RoleId, follows: impl Fn(&Membership) -> bool) -> Paths {
        let mut seen = BTreeSet::from([start]);
        let mut found = vec![(start, vec![start])];
        let mut next = 0;
        while next < found.len() {
            let (role, path) = found[next].clone();
            next += 1;
            for edge in &self.parents[role] {
                if follows(edge) && seen.insert(edge.role) {
                    let path = path.iter().copied().chain([edge.role]).collect();
                    found.push((edge.role, path));
                }
            }
        }
        found
    }

    /// Adds up what some roles hold when one role has them all.
    fn gather(&self, roles: impl Iterator<Item = RoleId>) -> Holdings {
        let mut found = Holdings::new();
        for role in roles {
            for hold in &self.schema_holds[role] {
                let schema = self.at(&mut found, hold.schema);
                schema.usage |= hold.usage;
                schema.create |= hold.create;
                schema.grantable_usage |= hold.grantable_usage;
                schema.grantable_create |= hold.grantable_create;
                schema.owns |= hold.owns;
            }
            for hold in &self.holds[role] {
                let place = &mut self.at(&mut found, hold.schema).places[hold.place];
                if hold.kind == ReasonKind::Columns {
                    place.columns |= hold.mask;
                } else {
                    place.mask |= hold.mask;
                }
                place.grantable |= hold.grantable;
                place.owns |= hold.owns;
            }
        }
        found
    }

    fn at<'a>(&self, found: &'a mut Holdings, schema: usize) -> &'a mut HeldInSchema {
        found.entry(schema).or_insert_with(|| HeldInSchema {
            places: vec![Held::default(); self.kinds[schema].len()],
            ..HeldInSchema::default()
        })
    }

    fn find_recipients(&mut self) {
        self.users = vec![Vec::new(); self.kinds.len()];
        self.shut_out = self
            .kinds
            .iter()
            .map(|places| vec![Vec::new(); places.len()])
            .collect();
        // PostgreSQL's own roles have something in every schema. Those that are
        // in them count, and the roles themselves are nobody.
        for role in (PUBLIC + 1..self.names.len())
            .filter(|&role| !self.superuser[role] && !self.names[role].starts_with("pg_"))
        {
            for (&schema, held) in &self.own[role] {
                if held.usage {
                    self.users[schema].push(role);
                    continue;
                }
                for (place, held) in held.places.iter().enumerate() {
                    if held.mask | held.columns != 0 || held.owns {
                        self.shut_out[schema][place].push(role);
                    }
                }
            }
        }
    }

    /// The same for a role and for those that whoever is given it can switch to.
    /// `SET ROLE` leaves behind what they had, so those have to give all of it.
    fn gives_access_in_all(
        &self,
        role: RoleId,
        schema: usize,
        place: Option<usize>,
    ) -> Option<Needs> {
        let switched = self.switchable[role]
            .iter()
            .filter_map(|&(other, _)| self.gives_access(other, schema, place))
            .filter(|needs| *needs == Needs::Nothing);
        self.gives_access(role, schema, place)
            .into_iter()
            .chain(switched)
            .min()
    }

    /// Whether handing out a role can give someone access to a place, or with no
    /// place to the schema itself, beyond what everyone has.
    fn gives_access(&self, role: RoleId, schema: usize, place: Option<usize>) -> Option<Needs> {
        let given = self.given[role].get(&schema)?;
        if given.owns {
            return Some(Needs::Nothing);
        }
        let held = given.places[place?];
        // PostgreSQL refuses memberships in a circle.
        let is_open = |other: &RoleId| !self.above[role].contains(other);
        if held.mask | held.columns != 0 || held.owns {
            if self.uses(role, schema) {
                Some(Needs::Nothing)
            } else {
                self.users[schema]
                    .iter()
                    .any(is_open)
                    .then_some(Needs::Usage)
            }
        } else {
            let mut waiting = self.shut_out[schema][place?].iter();
            (given.grantable_usage || given.usage && waiting.any(is_open))
                .then_some(Needs::Privileges)
        }
    }

    /// Whether handing out a role lets someone create tables in a schema, as
    /// themselves or after switching.
    fn gives_create(&self, role: RoleId, schema: usize) -> bool {
        let switchable = self.switchable[role].iter().map(|&(role, _)| role);
        [role].into_iter().chain(switchable).any(|role| {
            let given = self.given[role].get(&schema);
            given.is_some_and(|given| given.create)
        })
    }

    fn uses(&self, role: RoleId, schema: usize) -> bool {
        self.own[role].get(&schema).is_some_and(|held| held.usage)
    }

    fn is_before_16(&self) -> bool {
        self.map.server_version < 16
    }

    /// The roles that a role can hand out as itself.
    fn handed_out_by(&self, role: RoleId) -> Vec<Handing> {
        let is_open = |other: RoleId| {
            other != role && self.names[other] != "pg_database_owner" && !self.superuser[other]
        };
        let mut found: Vec<Handing> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut add = |role, path: &[RoleId], holder| {
            if is_open(role) && seen.insert(role) {
                found.push(Handing {
                    role,
                    path: path.to_vec(),
                    holder,
                    set: None,
                    way: Vec::new(),
                    via: None,
                    others: false,
                });
            }
        };
        // Before PostgreSQL 16, ADMIN counted through memberships that don't
        // inherit too, and CREATEROLE alone could hand out every role but
        // superusers.
        let before_16 = self.is_before_16().then(|| self.follow(role, |_| true));
        for (holder, path) in before_16.as_ref().unwrap_or(&self.inherited[role]) {
            for edge in self.parents[*holder].iter().filter(|edge| edge.admin) {
                add(edge.role, path, Some(*holder));
            }
        }
        if self.is_before_16() && self.createrole[role] {
            for other in PUBLIC + 1..self.names.len() {
                add(other, &[role], None);
            }
        }
        found
    }

    /// All the roles that a login can hand out, now or by giving itself others.
    fn hands_out(&self, login: RoleId) -> Vec<Handing> {
        if self.superuser[login] {
            return Vec::new();
        }
        let mut found: Vec<Handing> = Vec::new();
        let mut seen = BTreeSet::from([login]);
        let mut from = |found: &mut Vec<Handing>, role: RoleId, set, way: &[RoleId], via| {
            if self.superuser[role] {
                return;
            }
            for handing in self.handed_out_by(role) {
                if seen.insert(handing.role) {
                    found.push(Handing {
                        set,
                        way: way.to_vec(),
                        via,
                        ..handing
                    });
                }
            }
        };
        from(&mut found, login, None, &[], None);
        for (role, way) in &self.switchable[login] {
            from(&mut found, *role, Some(*role), way, None);
        }
        let mut next = 0;
        while next < found.len() {
            let Handing { role, set, .. } = found[next];
            // PostgreSQL refuses memberships in a circle.
            if self.above[role].contains(&login) {
                found[next].others = true;
            } else {
                from(&mut found, role, set, &[], Some(role));
                for (other, _) in &self.switchable[role] {
                    from(&mut found, *other, set, &[], Some(role));
                }
            }
            next += 1;
        }
        found
    }

    fn measure(&self, login: RoleId) -> LoginView {
        let mut view = LoginView {
            name: self.names[login].clone(),
            superuser: self.superuser[login],
            ..LoginView::default()
        };
        if view.superuser {
            return view;
        }
        fn at<'a>(
            access: &Access,
            reach: &'a mut BTreeMap<usize, Reach>,
            schema: usize,
        ) -> &'a mut Reach {
            reach.entry(schema).or_insert_with(|| Reach {
                schema: Cell::default(),
                places: vec![Cell::default(); access.kinds[schema].len()],
            })
        }
        let mut take = |holdings: &Holdings, is_now: bool| {
            for (&schema, held) in holdings {
                let reach = at(self, &mut view.reach, schema);
                let whole = if held.create { bits::CREATES } else { 0 }
                    | if held.owns { bits::OWNS } else { 0 }
                    | if held.grantable_usage || held.grantable_create {
                        bits::HANDS_OUT
                    } else {
                        0
                    };
                let control = |cell: &mut Cell, mask| {
                    if is_now {
                        cell.control |= mask;
                    } else {
                        cell.control_set |= mask;
                    }
                };
                control(&mut reach.schema, whole);
                for (cell, place) in reach.places.iter_mut().zip(&held.places) {
                    control(cell, whole);
                    if !held.usage {
                        continue;
                    }
                    if is_now {
                        cell.now |= place.mask;
                        cell.columns |= place.columns;
                    } else {
                        cell.set |= place.mask | place.columns;
                    }
                    let owns = if place.owns { bits::OWNS } else { 0 };
                    let passes_on = if place.grantable != 0 {
                        bits::HANDS_OUT
                    } else {
                        0
                    };
                    control(cell, owns | passes_on);
                }
            }
        };
        take(&self.own[login], true);
        for &(role, _) in &self.switchable[login] {
            if self.superuser[role] {
                view.switches_to_superuser = true;
            } else {
                take(&self.own[role], false);
            }
        }
        // What everyone holds says nothing about this login: by default, that is
        // every function in every schema.
        for (&schema, held) in &self.given[login] {
            if !self.uses(login, schema) {
                let reach = at(self, &mut view.reach, schema);
                for (cell, place) in reach.places.iter_mut().zip(&held.places) {
                    cell.blocked |= place.mask | place.columns;
                }
            }
        }

        // With ADMIN on a role, a login can give it to itself, and inherit it.
        // It says so when it takes one. Before PostgreSQL 16 its own setting
        // decided.
        let inherits = !self.is_before_16()
            || self
                .map
                .roles
                .iter()
                .any(|role| role.name == view.name && role.inherit);
        let mut held: BTreeSet<RoleId> = self.inherited[login].iter().map(|&(r, _)| r).collect();
        let mut others: BTreeSet<RoleId> = self.switchable[login].iter().map(|&(r, _)| r).collect();
        for handing in self.hands_out(login) {
            if !handing.others && inherits {
                held.extend(self.inherited[handing.role].iter().map(|&(role, _)| role));
            }
            let switchable = self.switchable[handing.role].iter().map(|&(role, _)| role);
            let roles: Vec<RoleId> = [handing.role].into_iter().chain(switchable).collect();
            if !handing.others {
                others.extend(&roles);
            }
            let schemas: BTreeSet<usize> = roles
                .iter()
                .flat_map(|&role| self.given[role].keys().copied())
                .collect();
            for schema in schemas {
                let creates = self.gives_create(handing.role, schema);
                let reach = at(self, &mut view.reach, schema);
                let cells = reach.places.iter_mut().enumerate();
                let cells = cells.map(|(place, cell)| (Some(place), cell));
                for (place, cell) in [(None, &mut reach.schema)].into_iter().chain(cells) {
                    let needs = self.gives_access_in_all(handing.role, schema, place);
                    if !creates && needs.is_none() {
                        continue;
                    }
                    if handing.set.is_some() {
                        cell.control_set |= bits::HANDS_OUT;
                    } else {
                        cell.control |= bits::HANDS_OUT;
                    }
                }
            }
        }
        view.could_be_superuser = others.iter().any(|&role| self.superuser[role]);
        let held = self.gather(held.into_iter());
        let actors = others.iter().filter(|&&role| !self.superuser[role]);
        let all: Vec<&Holdings> = [&held]
            .into_iter()
            .chain(actors.map(|&role| &self.own[role]))
            .collect();
        // One that may give USAGE can give it to all the others.
        let opened: BTreeSet<usize> = all
            .iter()
            .flat_map(|holdings| holdings.iter())
            .filter(|(_, held)| held.owns || held.grantable_usage)
            .map(|(&schema, _)| schema)
            .collect();
        for holdings in all {
            for (&schema, held) in holdings {
                if !held.usage && !opened.contains(&schema) {
                    continue;
                }
                let reach = at(self, &mut view.reach, schema);
                let places = held.places.iter().zip(&self.uses[schema]);
                for (cell, (place, uses)) in reach.places.iter_mut().zip(places) {
                    cell.could |= if place.owns {
                        *uses
                    } else {
                        place.mask | place.columns
                    };
                }
            }
        }
        // PostgreSQL's own roles hold something everywhere.
        view.reach.retain(|_, reach| *reach != empty(reach));
        view
    }

    fn named(&self, roles: &[RoleId]) -> Vec<String> {
        roles.iter().map(|&role| self.names[role].clone()).collect()
    }

    fn name(&self, role: Option<RoleId>) -> Option<String> {
        role.map(|role| self.names[role].clone())
    }

    /// Every way for a login to act, those without `SET ROLE` first.
    fn ways(&self, login: RoleId) -> Vec<Way> {
        let own = self.inherited[login].iter().map(|(role, path)| Way {
            role: *role,
            path: path.clone(),
            set: None,
            acts_as: login,
        });
        let switched = self.switchable[login].iter().flat_map(|(set, way)| {
            self.inherited[*set].iter().map(|(role, path)| Way {
                role: *role,
                path: way.iter().chain(&path[1..]).copied().collect(),
                set: Some(*set),
                acts_as: *set,
            })
        });
        let mut ways: Vec<Way> = own.chain(switched).collect();
        ways.sort_by_key(|way| (way.set.is_some(), way.path.len()));
        ways
    }

    fn route(&self, way: &Way) -> Route {
        Route {
            path: self.named(&way.path),
            set: self.name(way.set),
        }
    }

    fn handing(&self, handing: Handing) -> HandsOut {
        let path = if handing.way.is_empty() {
            handing.path
        } else {
            // The way ends with the role that the path starts with.
            handing
                .way
                .iter()
                .chain(&handing.path[1..])
                .copied()
                .collect()
        };
        HandsOut {
            role: self.names[handing.role].clone(),
            route: Route {
                path: self.named(&path),
                set: self.name(handing.set),
            },
            createrole: handing.holder.is_none(),
            via: self.name(handing.via),
            others: handing.others,
            creates: false,
            needs: None,
        }
    }

    /// The places that a report is about: one, or all that a lens shows.
    fn places(&self, schema: usize, place: Option<usize>, lens: Lens) -> BTreeSet<usize> {
        match place {
            Some(place) => BTreeSet::from([place]),
            None => (0..self.kinds[schema].len())
                .filter(|&place| self.kinds[schema][place].is_shown_by(lens))
                .collect(),
        }
    }

    /// The shortest reasons that add up to all that a login can do.
    fn reasons(
        &self,
        ways: &[Way],
        schema: usize,
        place: Option<usize>,
        lens: Lens,
    ) -> Vec<Reason> {
        let wanted = self.places(schema, place, lens);
        let mut taken: BTreeMap<usize, u16> = BTreeMap::new();
        let mut reasons = Vec::new();
        for way in ways {
            if self.superuser[way.acts_as] || !self.uses(way.acts_as, schema) {
                continue;
            }
            let first = reasons.len();
            for hold in &self.holds[way.role] {
                if hold.schema != schema || !wanted.contains(&hold.place) {
                    continue;
                }
                let taken = taken.entry(hold.place).or_default();
                let mask = hold.mask & !*taken;
                if mask == 0 {
                    continue;
                }
                // The whole table may still come from elsewhere.
                if hold.kind != ReasonKind::Columns {
                    *taken |= mask;
                }
                let mut same = reasons[first..].iter_mut();
                match same
                    .find(|reason: &&mut Reason| reason.kind == hold.kind && reason.mask == mask)
                {
                    Some(reason) => reason.places.push(hold.place),
                    None => reasons.push(Reason {
                        route: self.route(way),
                        kind: hold.kind,
                        mask,
                        places: vec![hold.place],
                    }),
                }
            }
        }
        reasons
    }

    fn control(
        &self,
        login: RoleId,
        ways: &[Way],
        schema: usize,
        place: Option<usize>,
        lens: Lens,
    ) -> Control {
        let lens = match lens {
            Lens::Future => Lens::Access,
            lens => lens,
        };
        let wanted = self.places(schema, place, lens);
        let mut owned = BTreeSet::new();
        // Per place, as an option on one table says nothing about another.
        let mut passed_on: BTreeMap<usize, u16> = BTreeMap::new();
        let mut found = Control::default();
        for way in ways {
            for hold in &self.schema_holds[way.role] {
                if hold.schema != schema {
                    continue;
                }
                if hold.create && found.creates.is_none() {
                    found.creates = Some(self.route(way));
                }
                if hold.owns && found.owns_schema.is_none() {
                    found.owns_schema = Some(self.route(way));
                }
                if hold.grantable_usage && found.grants_usage.is_none() {
                    found.grants_usage = Some(self.route(way));
                }
                if hold.grantable_create && found.grants_create.is_none() {
                    found.grants_create = Some(self.route(way));
                }
            }
            if !self.uses(way.acts_as, schema) {
                continue;
            }
            let (mut owns, first) = (Vec::new(), found.grants.len());
            for hold in &self.holds[way.role] {
                if hold.schema != schema || !wanted.contains(&hold.place) {
                    continue;
                }
                if hold.owns && owned.insert(hold.place) {
                    owns.push(hold.place);
                }
                let passed_on = passed_on.entry(hold.place).or_default();
                let mask = hold.grantable & !*passed_on;
                if mask == 0 {
                    continue;
                }
                let columns = hold.kind == ReasonKind::Columns;
                // The whole table may still come from elsewhere.
                if !columns {
                    *passed_on |= mask;
                }
                let mut same = found.grants[first..].iter_mut();
                match same.find(|grant| grant.mask == mask && grant.columns == columns) {
                    Some(grant) => grant.places.push(hold.place),
                    None => found.grants.push(Grantable {
                        route: self.route(way),
                        mask,
                        columns,
                        places: vec![hold.place],
                    }),
                }
            }
            if !owns.is_empty() {
                found.owns.push(Owned {
                    route: self.route(way),
                    places: owns,
                });
            }
        }
        found.hands = self
            .hands_out(login)
            .into_iter()
            .filter_map(|handing| {
                let places = [None].into_iter().chain(wanted.iter().copied().map(Some));
                let needs = places
                    .filter_map(|place| self.gives_access_in_all(handing.role, schema, place))
                    .min();
                let creates = self.gives_create(handing.role, schema);
                (creates || needs.is_some()).then(|| HandsOut {
                    creates,
                    needs,
                    ..self.handing(handing)
                })
            })
            .collect();
        found
    }

    /// Why a login has what it has in a schema, or in one place of it. `None`
    /// when there is no such login, schema or place.
    pub fn explain(
        &self,
        login: usize,
        schema: usize,
        place: Option<usize>,
        lens: Lens,
    ) -> Option<PlaceReport> {
        let id = *self.login_ids.get(login)?;
        let places = self.kinds.get(schema)?;
        if place.is_some_and(|place| place >= places.len()) {
            return None;
        }
        // The next table has no owner or grants to control yet.
        let controlled = place.filter(|&place| places[place] != GroupKind::NewTables);
        let ways = self.ways(id);
        let (reasons, control) = if self.superuser[id] {
            Default::default()
        } else {
            let reasons = match lens {
                Lens::Control => Vec::new(),
                Lens::Access | Lens::Future | Lens::Functions => {
                    self.reasons(&ways, schema, place, lens)
                }
            };
            (reasons, self.control(id, &ways, schema, controlled, lens))
        };
        let reach = self.logins[login].reach.get(&schema);
        let mut switchable = self.switchable[id].iter().map(|&(role, _)| role);
        Some(PlaceReport {
            reasons,
            control,
            blocked: reach.is_some_and(|reach| {
                let mut places = self.places(schema, place, lens).into_iter();
                places.any(|place| reach.places[place].blocked != 0)
            }),
            superuser: self
                .name(switchable.find(|&role| self.superuser[role] && !self.superuser[id])),
        })
    }

    /// All that a login has. `None` when there is no such login.
    pub fn report(&self, login: usize, lens: Lens) -> Option<LoginReport> {
        let id = *self.login_ids.get(login)?;
        let ways = self.ways(id);
        let owner = self.map.owner.as_ref();
        let schemas = match lens {
            Lens::Control => 0..0,
            Lens::Access | Lens::Future | Lens::Functions => 0..self.map.schemas.len(),
        };
        Some(LoginReport {
            owns_database: !self.superuser[id]
                && owner.is_some_and(|owner| ways.iter().any(|w| self.names[w.role] == *owner)),
            hands: self
                .hands_out(id)
                .into_iter()
                .map(|handing| self.handing(handing))
                .collect(),
            reasons: schemas
                .filter(|schema| self.logins[login].reach.contains_key(schema))
                .map(|schema| (schema, self.reasons(&ways, schema, None, lens)))
                .filter(|(_, reasons)| !reasons.is_empty())
                .collect(),
        })
    }

    fn other_creators(&self, schema: usize) -> OtherCreators {
        let listed: BTreeSet<&str> = self.map.schemas[schema]
            .future
            .iter()
            .map(|new| new.creator.as_str())
            .collect();
        // The ids of the roles of the map come first, in their order.
        let others = (PUBLIC + 1..).zip(&self.map.roles).filter(|(id, role)| {
            !role.superuser
                && !role.name.starts_with("pg_")
                && !listed.contains(role.name.as_str())
                && self.own[*id].get(&schema).is_some_and(|held| held.create)
        });
        let mut found = OtherCreators::default();
        for (_, role) in others {
            found.count += 1;
            if found.names.len() < NAMED_CREATORS {
                found.names.push(role.name.clone());
            }
        }
        found
    }

    pub fn view(&self) -> AccessView {
        let roles = &self.map.roles;
        AccessView {
            vague: self.map.vague,
            recorded: self.map.recorded.clone(),
            logins: self.logins.clone(),
            shut_out: roles
                .iter()
                .filter(|role| role.login && !role.connect)
                .map(|role| role.name.clone())
                .collect(),
            schemas: self
                .map
                .schemas
                .iter()
                .enumerate()
                .map(|(number, schema)| SchemaView {
                    other_creators: self.other_creators(number),
                    name: (number < self.named_schemas).then(|| schema.name.clone()),
                    owner: schema.owner.clone(),
                    create: schema.create.clone(),
                    places: schema
                        .groups
                        .iter()
                        .map(|group| PlaceView {
                            kind: group.kind,
                            names: group.names.clone(),
                            count: group.names.len().max(1),
                            owner: group.owner.clone(),
                            future: false,
                            row_security: group.row_security,
                            as_owner: group.as_owner,
                            uses: group.kind.uses(group.as_owner),
                            grants: group.grants.clone(),
                        })
                        .chain(schema.future.iter().map(|new| PlaceView {
                            kind: GroupKind::NewTables,
                            names: Vec::new(),
                            count: 1,
                            owner: Some(new.creator.clone()),
                            future: true,
                            row_security: false,
                            as_owner: false,
                            uses: bits::ANY_TABLE_USE,
                            grants: new.grants.clone(),
                        }))
                        .collect(),
                })
                .collect(),
            memberships: self.map.memberships.clone(),
        }
    }
}

fn empty(reach: &Reach) -> Reach {
    Reach {
        schema: Cell::default(),
        places: vec![Cell::default(); reach.places.len()],
    }
}

#[cfg(test)]
mod tests;
