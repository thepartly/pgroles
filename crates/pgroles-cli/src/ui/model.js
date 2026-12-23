/**
 * Who can do what, worked out from the memberships and grants that the server read.
 *
 * It follows the rules PostgreSQL applies: a role uses what it inherits, uses the
 * rest after SET ROLE, and needs USAGE on the schema as the same role that holds
 * the privilege. A live test compares the answers with PostgreSQL's own.
 *
 * A role is named by its name, and `null` is PUBLIC. A place is a group of tables
 * with the same owner and grants, or the tables that someone creates next.
 */
const BITS = { SELECT: 1, INSERT: 2, UPDATE: 4, DELETE: 8, TRUNCATE: 16, REFERENCES: 32, TRIGGER: 64, MAINTAIN: 128 };
const EVERYTHING = 255;
/** What control over a place consists of. */
const CREATE = 1, HANDS_OUT = 2, OWNS = 4;
const LENSES = {
  access: { level: mask => mask & 24 ? 3 : mask & 6 ? 2 : mask & 1 ? 1 : 0 },
  future: { level: mask => mask & 24 ? 3 : mask & 6 ? 2 : mask & 1 ? 1 : 0 },
  control: { level: mask => mask & OWNS ? 3 : mask & HANDS_OUT ? 2 : mask & CREATE ? 1 : 0 },
};
const PREDEFINED = { pg_read_all_data: 1, pg_write_all_data: 14, pg_maintain: 128 };

class Access {
  constructor(data) {
    Object.assign(this, data);
    this.byName = new Map(data.roles.map(role => [role.name, role]));
    this.logins = data.roles.filter(({ login, connect }) => login && connect).map(({ name }) => name);
    this.shutOut = data.roles.filter(({ login, connect }) => login && !connect).map(({ name }) => name);
    this.schemas = data.schemas.map(schema => ({
      ...schema,
      places: [...schema.groups.map(group => ({ ...group, count: group.count ?? group.names.length })),
        ...schema.future.map(({ creator, grants }) => ({ type: 'new tables', count: 1, names: [], owner: creator, grants, future: true }))],
    }));
    this.sizes = this.schemas.map(({ groups, places }) => places.slice(0, groups.length).reduce((sum, { count }) => sum + count, 0));
    this.parents = Map.groupBy(data.memberships, ({ member }) => member);
    // What each role holds by itself, before anything it inherits.
    this.holds = new Map();
    this.schemaHolds = new Map();
    const add = (map, role, value) => (map.get(role) ?? map.set(role, []).get(role)).push(value);
    this.schemas.forEach(({ owner, usage, create, places }, s) => {
      for (const role of usage) add(this.schemaHolds, role, { s, usage: true });
      for (const role of create) add(this.schemaHolds, role, { s, create: true });
      if (owner != null) add(this.schemaHolds, owner, { s, owns: true });
      for (const role of ['pg_read_all_data', 'pg_write_all_data']) add(this.schemaHolds, role, { s, usage: true, how: 'predefined' });
      places.forEach((place, g) => {
        const maskOf = names => names?.reduce((mask, name) => mask | (BITS[name] ?? 0), 0) ?? 0;
        if (place.owner != null) add(this.holds, place.owner, { s, g, mask: 0, owns: true });
        for (const { role, privileges, grantable, columns } of place.grants) {
          add(this.holds, role, { s, g, mask: maskOf(privileges), grantable: maskOf(grantable), columns: !!columns, how: role === null ? 'public' : role === place.owner ? 'owner' : 'grant' });
        }
        for (const [role, mask] of Object.entries(PREDEFINED)) add(this.holds, role, { s, g, mask, how: 'predefined' });
      });
    });
    this.memo = { inherited: new Map(), switchable: new Map(), own: new Map(), above: new Map(), given: new Map() };
    this.isSuper = this.logins.map(name => this.isAll(name));
    this.reach = this.logins.map(name => this.measure(name));
  }
  remember(what, role, work) {
    const known = this.memo[what];
    return known.get(role) ?? known.set(role, work()).get(role);
  }
  /** Follows memberships breadth first, all of them or those with an option. Gives the path to each role, by role. */
  follow(start, option) {
    const found = new Map([[start, [start]]]);
    for (const [role, path] of found) for (const edge of this.parents.get(role) ?? []) {
      if ((!option || edge[option]) && !found.has(edge.role)) found.set(edge.role, [...path, edge.role]);
    }
    return found;
  }
  /** The roles whose privileges a role uses without doing anything, itself included. */
  inherited(role) { return this.remember('inherited', role, () => this.follow(role, 'inherit').set(null, [role])); }
  /** The other roles it can SET ROLE to. */
  switchable(role) {
    return this.remember('switchable', role, () => { const found = this.follow(role, 'set'); found.delete(role); return found; });
  }
  /** Adds up what some roles hold when one role has them all, by schema. */
  gather(roles) {
    const found = new Map();
    const at = s => found.get(s) ?? found.set(s, { usage: false, create: false, owns: false, places: this.schemas[s].places.map(() => ({ mask: 0, columns: 0, grantable: 0, owns: false })) }).get(s);
    for (const role of roles) {
      for (const { s, usage, create, owns } of this.schemaHolds.get(role) ?? []) {
        const schema = at(s);
        schema.usage ||= !!usage; schema.create ||= !!create; schema.owns ||= !!owns;
      }
      for (const { s, g, mask, columns, grantable, owns } of this.holds.get(role) ?? []) {
        const place = at(s).places[g];
        place[columns ? 'columns' : 'mask'] |= mask;
        place.grantable |= grantable ?? 0;
        place.owns ||= !!owns;
      }
    }
    return found;
  }
  isAll(role) { return !!this.byName.get(role)?.superuser; }
  /** What a role can do as itself. */
  own(role) { return this.remember('own', role, () => this.gather(this.inherited(role).keys())); }
  /** Whether handing out a role gives access to a place, beyond what everyone has. */
  givesAccess(role, s, g) {
    const usable = this.own(role).get(s), given = this.remember('given', role, () => this.gather([...this.inherited(role).keys()].filter(name => name !== null))).get(s);
    if (given?.owns) return true;
    const place = usable?.usage && given?.places[g];
    return !!place && !!(place.mask | place.columns || place.owns);
  }
  /** The roles that a role can hand out as itself, to itself too, with who holds ADMIN on each. */
  handedOutBy(role) {
    const found = new Map(), isOpen = name => name !== role && name !== 'pg_database_owner' && !this.isAll(name), isOld = this.serverVersion < 16;
    // Before PostgreSQL 16, ADMIN counted through memberships that don't inherit
    // too, and CREATEROLE alone could hand out every role but superusers.
    for (const [holder, path] of isOld ? this.remember('above', role, () => this.follow(role)) : this.inherited(role)) for (const edge of this.parents.get(holder) ?? []) {
      if (edge.admin && isOpen(edge.role) && !found.has(edge.role)) found.set(edge.role, { path, holder });
    }
    if (isOld && this.byName.get(role)?.createrole) {
      for (const { name } of this.roles) if (isOpen(name) && !found.has(name)) found.set(name, { path: [role], holder: null });
    }
    return found;
  }
  /**
   * The roles that a login could give to others, and to itself unless `others`
   * says so. `via` is the role it would have to give itself before, and `set` the
   * one it would have to switch to.
   */
  handsOut(login) {
    if (this.isAll(login)) return new Map();
    const found = new Map();
    const from = (role, more) => { if (!this.isAll(role)) for (const [name, how] of this.handedOutBy(role)) if (name !== login && !found.has(name)) found.set(name, { ...how, ...more }); };
    from(login, { set: null, via: null });
    for (const [role, path] of this.switchable(login)) from(role, { set: role, via: null, way: path });
    for (const [name, how] of found) {
      const { set } = how;
      // PostgreSQL refuses memberships in a circle, so this one is only for others.
      if (this.remember('above', name, () => this.follow(name)).has(login)) { how.others = true; continue; }
      from(name, { set, via: name });
      for (const role of this.switchable(name).keys()) from(role, { set, via: name });
    }
    return found;
  }
  /** Per schema that a login reaches: what it can do in each place, now and after SET ROLE. */
  measure(login) {
    const reach = new Map();
    if (this.isAll(login)) return reach;
    const at = s => reach.get(s) ?? reach.set(s, this.schemas[s].places.map(() => ({ now: 0, columns: 0, set: 0, could: 0, control: 0, controlSet: 0, blocked: 0 }))).get(s);
    const take = (gathered, when) => {
      for (const [s, { usage, create, owns, places }] of gathered) {
        const cells = at(s), isNow = when === 'now', control = isNow ? 'control' : 'controlSet';
        // A schema without tables has no place of its own to keep this in.
        cells.bare ??= { control: 0, controlSet: 0 };
        for (const cell of [cells.bare, ...cells]) cell[control] |= (create ? CREATE : 0) | (owns ? OWNS : 0);
        places.forEach(({ mask, columns, grantable, owns }, g) => {
          const cell = cells[g];
          if (!usage) { if (isNow) cell.blocked |= mask | columns; return; }
          if (isNow) { cell.now |= mask; cell.columns |= columns; } else cell.set |= mask | columns;
          cell[control] |= (owns ? OWNS : 0) | (grantable ? HANDS_OUT : 0);
        });
      }
    };
    take(this.own(login), 'now');
    for (const role of this.switchable(login).keys()) {
      if (this.isAll(role)) reach.switchesToSuper = true; else take(this.own(role), 'set');
    }
    // With ADMIN on a role, a login can give it to itself, and inherit it.
    const handsOut = this.handsOut(login), all = new Set(this.inherited(login).keys()), others = new Set(this.switchable(login).keys());
    // It says so when it takes one. Before PostgreSQL 16 its own setting decided.
    const inherits = !(this.serverVersion < 16) || this.byName.get(login).inherit;
    for (const [role, { set, others: isForOthers }] of handsOut) {
      if (!isForOthers && inherits) for (const name of this.inherited(role).keys()) all.add(name);
      for (const name of [role, ...this.switchable(role).keys()]) {
        if (!isForOthers) others.add(name);
        for (const s of this.own(name).keys()) {
          const cells = at(s);
          cells.bare ??= { control: 0, controlSet: 0 };
          for (const [g, cell] of [[null, cells.bare], ...cells.entries()]) if (this.givesAccess(name, s, g)) cell[set ? 'controlSet' : 'control'] |= HANDS_OUT;
        }
      }
    }
    for (const gathered of [this.gather(all), ...[...others].filter(role => !this.isAll(role)).map(role => this.own(role))]) {
      for (const [s, { usage, owns, places }] of gathered) if (usage || owns) {
        const cells = at(s);
        places.forEach(({ mask, columns, owns }, g) => { cells[g].could |= owns ? EVERYTHING : mask | columns; });
      }
    }
    reach.couldBeSuper = [...others].some(role => this.isAll(role));
    return reach;
  }
  /** The places of a schema that a lens is about, as `[index, tables]`. */
  placesOf(s, lens) {
    const { places } = this.schemas[s];
    return [...places.entries()].filter(([, { future }]) => !!future === (lens === 'future')).map(([g, { count }]) => [g, count]);
  }
  /** What a login can do in the places of a lens, as `{ now, columns, set, count }`. */
  cells(l, s, g, lens) {
    const cells = this.reach[l].get(s), places = g == null ? this.placesOf(s, lens) : [[g, this.schemas[s].places[g].count]];
    if (!cells) return [];
    const read = (cell, count) => lens === 'control' ? { now: cell.control, columns: 0, set: cell.controlSet, count } : { now: cell.now, columns: cell.columns, set: cell.set, count };
    if (lens === 'control' && !places.length) return cells.bare ? [read(cells.bare, 1)] : [];
    return places.map(([g, count]) => read(cells[g], count));
  }
  all(l) { return this.isSuper[l] ? 'now' : this.reach[l].switchesToSuper ? 'set' : null; }
  /** `now` without and `most` with SET ROLE, from 0 for nothing to 3. */
  level(l, s, g, lens = 'access') {
    if (this.isSuper[l]) return { now: 3, most: 3 };
    let now = 0, set = 0;
    for (const cell of this.cells(l, s, g, lens)) { now |= cell.now | cell.columns; set |= cell.set; }
    const { level } = LENSES[lens];
    return { now: level(now), most: this.all(l) ? 3 : level(now | set) };
  }
  /** Whether a login could give itself more than it has: as the owner, or through ADMIN. */
  couldGain(l, s, g) {
    if (this.all(l)) return false;
    if (this.reach[l].couldBeSuper) return true;
    const { level } = LENSES.access, cells = this.reach[l].get(s);
    return !!cells && (g == null ? this.placesOf(s, 'access').map(([g]) => g) : [g]).some(g => {
      const { now, columns, set, could } = cells[g];
      return level(could) > level(now | columns | set);
    });
  }
  can(l, s, g, bit, lens = 'access') { return !!this.all(l) || this.cells(l, s, g, lens).some(({ now, columns, set }) => (now | columns | set) & bit); }
  /** How one privilege is held over a place: none, has, some or set. */
  kind(l, s, g, bit, lens = 'access') {
    if (this.isSuper[l]) return { kind: 'has', n: 0, of: 0 };
    let of = 0, now = 0, columns = 0, set = 0;
    for (const [, count] of g == null ? this.placesOf(s, lens) : [[g, this.schemas[s].places[g].count]]) of += count;
    for (const cell of this.cells(l, s, g, lens)) {
      if (cell.now & bit) now += cell.count; else if (cell.columns & bit) columns += cell.count; else if (cell.set & bit) set += cell.count;
    }
    of ||= 1;
    if (this.all(l) && !now && !columns) return { kind: 'set', n: of, of };
    if (now + columns) return { kind: now === of && !this.vague ? 'has' : 'some', n: now + columns, of, columns: columns > 0 };
    return set ? { kind: 'set', n: set, of } : { kind: 'none', n: 0, of };
  }
  /** Every way to a role: `{ role, path, set }`, what needs no SET ROLE first. */
  routes(login) {
    const routes = [...this.inherited(login)].map(([role, path]) => ({ role, path, set: null, as: login }));
    for (const [set, way] of this.switchable(login)) for (const [role, path] of this.inherited(set)) routes.push({ role, path: [...way, ...path.slice(1)], set, as: set });
    return routes.sort((a, b) => !!a.set - !!b.set || a.path.length - b.path.length);
  }
  /** Why a login can use a place, as `{ route, how, mask, places }`. */
  why(l, s, g, lens = 'access') {
    const reasons = [], taken = new Map(), wanted = new Set(g == null ? this.placesOf(s, lens).map(([g]) => g) : [g]);
    for (const route of this.routes(this.logins[l])) {
      if (this.isAll(route.as) || !this.own(route.as).get(s)?.usage) continue;
      for (const hold of this.holds.get(route.role) ?? []) {
        if (hold.s !== s || !wanted.has(hold.g)) continue;
        const free = hold.mask & ~(taken.get(hold.g) ?? 0);
        if (!free) continue;
        if (!hold.columns) taken.set(hold.g, (taken.get(hold.g) ?? 0) | free);
        const how = hold.columns ? 'columns' : hold.how;
        const same = reasons.find(reason => reason.route === route && reason.how === how && reason.mask === free);
        if (same) same.places.push(hold.g); else reasons.push({ route, how, mask: free, places: [hold.g] });
      }
    }
    return reasons;
  }
  /** What control a login has over a place, and how it got it. */
  control(l, s, g) {
    const login = this.logins[l], wanted = new Set(g == null ? this.placesOf(s, 'access').map(([g]) => g) : [g]);
    const found = { owns: [], ownsSchema: null, creates: null, grants: [], hands: [] }, seen = new Set();
    for (const route of this.routes(login)) {
      for (const { s: at, create, owns } of this.schemaHolds.get(route.role) ?? []) if (at === s) {
        if (create) found.creates ??= route;
        if (owns) found.ownsSchema ??= route;
      }
      if (!this.own(route.as).get(s)?.usage) continue;
      const owned = [], passed = [];
      for (const hold of this.holds.get(route.role) ?? []) if (hold.s === s && wanted.has(hold.g)) {
        if (hold.owns && !seen.has('o' + hold.g)) { seen.add('o' + hold.g); owned.push(hold.g); }
        if (hold.grantable && !seen.has('g' + hold.g)) { seen.add('g' + hold.g); passed.push(hold); }
      }
      if (owned.length) found.owns.push({ route, places: owned });
      if (passed.length) found.grants.push({ route, mask: passed.reduce((mask, { grantable }) => mask | grantable, 0), places: passed.map(({ g }) => g) });
    }
    for (const [role, how] of this.handsOut(login)) {
      const reaches = [role, ...this.switchable(role).keys()].some(name => [null, ...wanted].some(g => this.givesAccess(name, s, g)));
      if (reaches) found.hands.push({ role, ...how });
    }
    return found;
  }
  /** Puts what is most alike next to each other, from the widest reach on. */
  static alike(vectors) {
    const left = new Set(vectors.keys()), sum = vectors.map(vector => vector.reduce((a, b) => a + b, 0)), order = [];
    let last = [...left].reduce((a, b) => sum[b] > sum[a] ? b : a, 0);
    while (left.size) {
      left.delete(last);
      order.push(last);
      let best = -1, score = -1;
      for (const i of left) {
        let both = 0;
        for (let k = 0; k < vectors[i].length; k++) both += Math.min(vectors[i][k], vectors[last][k]);
        const now = both / (sum[i] + sum[last] - both || 1) + sum[i] / 1e7;
        if (now > score) { score = now; best = i; }
      }
      last = best;
    }
    return order;
  }
}

/** Reads the graph in a review file. It names no tables, only that a role holds something on some or all of them. */
const fromReview = file => {
  const graph = file?.recorded?.visual ?? file;
  if (!Array.isArray(graph?.nodes) || !Array.isArray(graph?.edges)) throw new Error('This is not a pgroles review file.');
  const name = id => { const role = id.replace(/^(role|external):/, ''); return role.toUpperCase() === 'PUBLIC' ? null : role; };
  const schemas = new Map(), kinds = { table: 'tables', view: 'views', materialized_view: 'materialized views' };
  const memberships = [];
  for (const { kind, source, target, label } of graph.edges) {
    if (kind === 'membership') memberships.push({ member: name(source), role: name(target), inherit: !label.includes('NOINHERIT'), set: true, admin: /\bADMIN\b/.test(label) });
    const [, type, schema] = kind === 'grant' ? target.split(':') : [];
    if (!kinds[type]) continue;
    const groups = schemas.get(schema) ?? schemas.set(schema, new Map()).get(schema);
    const group = groups.get(type) ?? groups.set(type, { type: kinds[type], count: 1, names: [], owner: null, grants: [] }).get(type);
    group.grants.push({ role: name(source), privileges: label.split(',').map(privilege => privilege.trim()) });
  }
  const roles = graph.nodes.filter(({ kind, label }) => (kind === 'role' || kind === 'external_principal') && label.toUpperCase() !== 'PUBLIC')
    .map(({ label, kind, login }) => ({ name: label, login: !!login || kind === 'external_principal', superuser: false, createrole: false, connect: true }));
  return new Access({
    vague: true, owner: null, memberships, roles: roles.sort((a, b) => a.name < b.name ? -1 : 1),
    // It doesn't say who may use a schema either, so everyone is taken to.
    schemas: [...schemas].sort(([a], [b]) => a < b ? -1 : 1).map(([name, groups]) => ({ name, owner: null, usage: [null], create: [], groups: [...groups.values()], future: [] })),
  });
};
