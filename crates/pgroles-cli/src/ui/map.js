// ---- Who has access ----
//
// pgroles works out who can do what, and why. This only adds up its answers for
// a square, and draws them.

const BITS = { SELECT: 1, INSERT: 2, UPDATE: 4, DELETE: 8, TRUNCATE: 16, REFERENCES: 32, TRIGGER: 64, MAINTAIN: 128, EXECUTE: 256, AS_OWNER: 512, IN_TRIGGERS: 1024, USAGE: 2048 };
/** What control over a place consists of. */
const CREATES = 1, HANDS_OUT = 2, OWNS = 4;

const USES = [['R', 'read', 1], ['I', 'insert', 2], ['U', 'update', 4], ['D', 'delete', 8]];
const MORE_USES = [['truncate', 16], ['reference', 32], ['add triggers', 64], ['maintain', 128], ['call', 256], ['add triggers that run', 1024], ['use', 2048]];
/** The four that change or read rows, and one square for all the others. */
const MARKS = [...USES, ['+', 'do more', 240]];
const CALLS = [['E', 'call', 256], ['O', 'call with its owner’s rights', 512], ['T', 'add triggers that run it', 1024], ['F', 'use a foreign server', 2048]];
/** What the places of a schema are called, one and many. */
const THINGS = { tables: 'table', views: 'view', materialized_views: 'materialized view', foreign_tables: 'foreign table', functions: 'function', procedures: 'procedure', trigger_functions: 'trigger function', event_trigger_functions: 'event trigger function', foreign_servers: 'foreign server', foreign_data_wrappers: 'foreign-data wrapper', new_tables: 'new table' };
/** Which of them a lens is about. Control is about all but the next table. */
const ON_TABLES = new Set(['tables', 'views', 'materialized_views', 'foreign_tables']);
const isShownBy = ({ type, future }, lens) => future ? lens === 'future' : lens === 'control' || (type !== 'event_trigger_functions' && lens !== 'future' && ON_TABLES.has(type) === (lens === 'access'));
/** What the map can be about: its title, letters and colours, and what each colour means. */
const SHOWS = {
  access: { title: 'use the tables', letters: MARKS, ink: 'l', levels: ['read, or only reference, add triggers or maintain', 'insert or update', 'delete or truncate, on at least one table'], corner: 'could give itself more, as an owner or through ADMIN or a grant option' },
  control: { title: 'own or hand out', letters: [['O', 'own', OWNS], ['H', 'hand out access', HANDS_OUT], ['C', 'create tables', CREATES]], ink: 'c', levels: ['create tables', 'hand out access, through ADMIN or a grant option', 'own the schema or something in it'] },
  future: { title: 'use the next table', letters: MARKS, ink: 'l', levels: ['read, or only reference, add triggers or maintain', 'insert or update', 'delete or truncate'], corner: 'has access today, but gets none on the next table by a listed creator' },
  functions: { title: 'call functions, use foreign servers', letters: CALLS, ink: 'l', levels: ['call functions, or add triggers that run them', 'use a foreign server', 'call a function with its owner’s rights'], corner: 'could give itself more, as an owner or through ADMIN or a grant option' },
};
/** What a lens tells apart in words. The square `+` stands for several. */
const choices = lens => SHOWS[lens].letters.flatMap(([letter, verb, bit]) => letter === '+' ? MORE_USES.filter(([, more]) => more & bit) : [[verb, bit]]);
const MAY_GAIN = new Set(['access', 'functions']);
/** How far access goes, from 0 for none to 3, for the colour of a square. */
const depthOf = (mask, lens) => lens === 'control' ? mask & OWNS ? 3 : mask & HANDS_OUT ? 2 : mask & CREATES ? 1 : 0 : lens === 'functions' ? mask & 512 ? 3 : mask & 2048 ? 2 : mask & 1280 ? 1 : 0 : mask & 24 ? 3 : mask & 6 ? 2 : mask ? 1 : 0;

/** One answer of pgroles. Logins, schemas and the places in a schema go by their number. */
class Shown {
  constructor(data) {
    Object.assign(this, data);
    this.names = data.logins.map(({ name }) => name);
    // Foreign servers are in no schema, but have a column like one.
    for (const schema of this.schemas) if (schema.name == null) Object.assign(schema, { name: 'Foreign servers', isOutside: true });
    this.parents = Map.groupBy(data.memberships, ({ member }) => member);
    this.answers = new Map();
    const levels = this.logins.map((_, l) => this.schemas.map((_, s) => this.level(l, s).most));
    this.orders = { rows: alike(levels), cols: alike(this.schemas.map((_, s) => levels.map(row => row[s]))) };
  }
  /** Asks why. The same question is only asked once. */
  why(l, lens, s, g) {
    const query = new URLSearchParams({ lens, ...(s != null && { schema: s }), ...(g != null && { place: g }) });
    const key = `_maps/${this.id}/${l}?${query}`;
    if (!this.answers.has(key)) this.answers.set(key, call('GET', key).catch(error => { this.answers.delete(key); throw error; }));
    return this.answers.get(key);
  }
  /** The places of a schema that a lens is about. */
  placesOf(s, lens) { return [...this.schemas[s].places.keys()].filter(g => isShownBy(this.schemas[s].places[g], lens)); }
  /** How many things a lens shows in a schema. */
  size(s, lens) { return this.placesOf(s, lens).reduce((sum, g) => sum + this.schemas[s].places[g].count, 0); }
  /** What a login can do in the places of a lens. `set` is what SET ROLE adds. */
  cells(l, s, g, lens) {
    const reach = this.logins[l].reach[s], places = g == null ? this.placesOf(s, lens) : [g];
    if (!reach) return [];
    const read = ([now, columns, set, could, control, controlSet], count) => lens === 'control' ? { now: control, columns: 0, set: controlSet, could: 0, count } : { now, columns, set, could, count };
    if (lens === 'control' && !places.length) return [read(reach.schema, 1)];
    return places.map(g => read(reach.places[g], this.schemas[s].places[g].count));
  }
  /** Whether a login can do anything, and if only after SET ROLE. */
  all(l) { const { superuser, switchesToSuperuser } = this.logins[l]; return superuser ? 'now' : switchesToSuperuser ? 'set' : null; }
  /** `now` without and `most` with SET ROLE. */
  level(l, s, g, lens = 'access') {
    if (this.logins[l].superuser) return { now: 3, most: 3 };
    let now = 0, set = 0;
    for (const cell of this.cells(l, s, g, lens)) { now |= cell.now | cell.columns; set |= cell.set; }
    return { now: depthOf(now, lens), most: this.all(l) ? 3 : depthOf(now | set, lens) };
  }
  couldGain(l, s, g, lens) {
    if (this.all(l)) return false;
    return this.logins[l].couldBeSuperuser || this.cells(l, s, g, lens).some(({ now, columns, set, could }) => could & ~(now | columns | set));
  }
  /** How many things there are in a square that this can be done with. */
  extent(s, g, bit, lens) {
    return (g == null ? this.placesOf(s, lens) : [g]).map(g => this.schemas[s].places[g]).reduce((sum, { uses, count }) => sum + (lens === 'control' || uses & bit ? count : 0), 0);
  }
  can(l, s, g, bit, lens) { return this.all(l) ? lens === 'control' || this.extent(s, g, bit, lens) > 0 : this.cells(l, s, g, lens).some(({ now, columns, set }) => (now | columns | set) & bit); }
  /** How one privilege is held over a square: none, has, some or set. */
  kind(l, s, g, bit, lens) {
    let of = this.extent(s, g, bit, lens), now = 0, columns = 0, set = 0;
    if (!of && lens !== 'control') return { kind: 'none', n: 0, of };
    if (this.logins[l].superuser) return { kind: 'has', n: 0, of: 0 };
    for (const cell of this.cells(l, s, g, lens)) {
      if (cell.now & bit) now += cell.count; else if (cell.columns & bit) columns += cell.count; else if (cell.set & bit) set += cell.count;
    }
    of ||= 1;
    if (this.all(l) && !now && !columns) return { kind: 'set', n: of, of };
    if (now + columns) return { kind: now === of && !this.vague ? 'has' : 'some', n: now + columns, of, columns: columns > 0 };
    return set ? { kind: 'set', n: set, of } : { kind: 'none', n: 0, of };
  }
}
/** Puts what is most alike next to each other, from the widest reach on. */
const alike = vectors => {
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
};
const verbs = mask => [...USES.map(([, verb, bit]) => [verb, bit]), ...MORE_USES].filter(([, bit]) => mask & bit).map(([verb]) => verb);
/** What can be shown, by key. A model is kept once it is read. */
const sources = {};
let model, shownError, reading = 0;
/** `schema` narrows the map to one of them. `picked` is what the panel explains. */
const view = { source: null, lens: 'access', role: '', place: '', only: 0, order: 'alike', schema: null, picked: null, cursor: [0, 0], rows: [], cols: [] };

const readSource = async key => {
  const source = sources[key], asked = ++reading;
  if ($('refresh')) $('refresh').disabled = true;
  try {
    source.model = new Shown(await call('GET', source.path));
    source.readAt = new Date().toISOString();
    delete source.error;
  } catch (error) { source.error = error.message; }
  if (asked === reading && $('refresh')) $('refresh').disabled = false;
};
/** What a file is about. Everything read from it is labelled with this. */
const RECORDED = {
  after_plan: { tag: 'projected after plan', lead: 'Projected after the plan. This is not what the database allows now.', about: 'It is what the database would allow once the plan in this review has run.' },
  declared: { tag: 'as declared', lead: 'As a manifest declares it. This is not what the database allows now.', about: 'No database was asked.' },
  current: { tag: 'recorded earlier', lead: 'Recorded earlier. The database may have changed since.', about: '' },
  unknown: { tag: 'from a file', lead: 'From a file that doesn’t say whether this was read from a database or planned.', about: '' },
};
const recorded = () => model.recorded && RECORDED[model.recorded.state];
const drawRecorded = () => {
  $('map-recorded').hidden = !recorded();
  if (!recorded()) return;
  const { target, capturedAt, mode } = model.recorded, { lead, about } = recorded();
  const kept = model.recorded.state === 'after_plan' && { additive: 'The plan is additive, so access that isn’t declared stays.', adopt: 'The plan adopts, so it drops no roles.' }[mode];
  $('map-recorded').replaceChildren(h('b', {}, lead), h('p', {}, [about, target && target !== 'unspecified' && `Database: ${target}.`, capturedAt && `Made on ${clock(capturedAt)}.`, kept].filter(Boolean).join(' ')),
    h('p.small', {}, 'The file doesn’t say who has USAGE on a schema, whether a member may SET ROLE, who is a superuser, who owns what, or which tables a grant covers. The map assumes the USAGE and SET ROLE, so some of this access may not work.'));
};
const openSource = async (key, again) => {
  view.source = key;
  const source = sources[key];
  model = again ? model : source.model;
  if (!model) drawMissing('Reading the database…');
  if (source.path && (again || !source.model)) await readSource(key);
  if (view.source !== key) return;
  shownError = source.error;
  model = source.model;
  if (!model) { drawMissing(source.error, true); return; }
  $('map-body').hidden = false;
  $('map-missing').hidden = !shownError;
  if (shownError) $('map-missing').replaceChildren(h('p.note.warn', {}, `This is what was read before. Reading it again failed: ${shownError}`));
  Object.assign(view, { schema: null, picked: null, cursor: [0, 0] });
  if (!again) {
    Object.assign(view, { role: '', place: '', only: 0 });
    for (const id of ['find-role', 'find-place']) $(id).value = '';
  }
  // A review file doesn't say who owns anything or what new tables get.
  $('lens').disabled = !!model.vague;
  if (model.vague) view.lens = 'access';
  drawLens();
  drawRecorded();
  arrange();
};
const drawMissing = (text, isError) => {
  $('map-recorded').hidden = true;
  $('map-body').hidden = true;
  $('map-missing').hidden = false;
  $('map-missing').replaceChildren(h(isError ? 'p.note.warn' : 'p.soft', {}, text));
};
const drawLens = () => {
  $('lens').value = view.lens;
  $('only').replaceChildren(...[['do any of it', 0], ...choices(view.lens)].map(([text, value]) => h('option', { value }, text)));
  $('only').value = view.only;
};
const tableName = (s, g) => {
  const { names, type, count, future, owner } = model.schemas[s].places[g];
  if (future) return `New, by ${owner}`;
  return names.length ? names.length === 1 ? names[0] : `${names[0]} and ${count - 1} more` : THINGS[type] + 's';
};
const placeName = ({ s, g }) => g == null ? model.schemas[s].name : model.schemas[s].isOutside ? tableName(s, g) : `${model.schemas[s].name}.${tableName(s, g)}`;

/** Whether a login has access to what is there now, but gets none when the next table is created. */
const misses = (l, s, g) => !!model.level(l, s, null).most && (g == null ? model.placesOf(s, 'future') : [g]).some(g => !model.level(l, s, g, 'future').most);

/** Chooses what is on the map. What nobody shown has access to is left out. */
const arrange = () => {
  const { names: logins, schemas } = model, role = view.role.toLowerCase(), place = view.place.toLowerCase();
  const { lens } = view, has = (l, { s, g }) => view.only ? model.can(l, s, g, view.only, lens) : model.level(l, s, g, lens).most || (lens === 'future' && misses(l, s, g));
  const order = view.order === 'alike' ? model.orders : { rows: [...logins.keys()], cols: [...schemas.keys()] };
  let cols = view.schema != null ? model.placesOf(view.schema, lens).map(g => ({ s: view.schema, g })) : order.cols.filter(s => lens === 'control' || model.placesOf(s, lens).length).map(s => ({ s, g: null }));
  if (place && view.schema == null) cols = cols.filter(({ s }) => schemas[s].name.toLowerCase().includes(place) || model.placesOf(s, lens).some(g => schemas[s].places[g].names.some(name => name.toLowerCase().includes(place))));
  let rows = order.rows.filter(l => logins[l].toLowerCase().includes(role));
  if (view.only || view.schema != null || place) rows = rows.filter(l => cols.some(place => has(l, place)));
  if (role || view.only) cols = cols.filter(place => rows.some(l => has(l, place)));
  Object.assign(view, { rows, cols, cursor: [Math.min(view.cursor[0], rows.length - 1), Math.min(view.cursor[1], cols.length - 1)] });
  $('grid').scrollTo(0, 0);
  drawCrumbs();
  layout();
  drawKey();
  drawWhy();
  say();
};
const drawCrumbs = () => {
  const { rows, cols } = view, of = (n, all, one, many) => n === all ? `${n.toLocaleString()} ${n === 1 ? one : many}` : `${n.toLocaleString()} of ${all.toLocaleString()} ${many}`;
  const things = cols.reduce((sum, { s, g }) => sum + (g == null ? model.size(s, view.lens) : model.schemas[s].places[g].count), 0), one = view.lens === 'access' ? 'table' : 'object';
  const columns = cols.filter(({ s }) => !model.schemas[s].isOutside).length, all = model.schemas.filter(({ isOutside }) => !isOutside).length;
  $('crumbs').replaceChildren(...[view.schema != null && h('button', { id: 'back', type: 'button', onclick: back }, '← All'),
    h('p', {}, view.schema != null && [h('b', {}, model.schemas[view.schema].name), ' · '],
      h('span.soft', {}, [of(rows.length, model.logins.length, 'login', 'logins'), view.schema == null && of(columns, all, 'schema', 'schemas'), !model.vague && view.lens !== 'future' && plural(things, one)].filter(Boolean).join(', '))),
    sources[view.source].readAt && h('p.small.soft.read-at', {}, 'Read ', ago(sources[view.source].readAt), h('button', { id: 'refresh', type: 'button', onclick: () => openSource(view.source, true) }, 'Read again'))].filter(Boolean));
  tick();
};
const back = () => { Object.assign(view, { schema: null, picked: null }); arrange(); $('grid').focus({ preventScroll: true }); };

// The map is painted, as hundreds of roles by hundreds of schemas are too many elements for a page.
const shape = { label: 180, head: 0, cw: 0, ch: 0, width: 0, height: 0, letters: false };
const ink = {};
const mixInks = () => {
  const probe = document.body.appendChild(h('i'));
  for (const name of ['ink', 'soft', 'line', 'panel', 'well', 'amber', 'amber-bg', 'amber-line', 'teal', 'teal-bg', 'teal-line', 'l1', 'l2', 'l3', 'c1', 'c2', 'c3']) {
    probe.style.color = `var(--${name})`;
    ink[name] = getComputedStyle(probe).color;
  }
  ink.sans = getComputedStyle(probe).fontFamily;
  probe.remove();
};
const layout = () => {
  const box = $('grid'), { rows, cols } = view, width = box.clientWidth;
  if (!width) return;
  shape.label = Math.min(width < 500 ? 120 : 200, 30 + Math.max(60, ...rows.map(l => model.names[l].length * 7.2)));
  const room = width - shape.label;
  const least = Math.max(112, SHOWS[view.lens].letters.length * 25 + 14);
  shape.letters = cols.length * least <= room || cols.length <= 3;
  shape.cw = shape.letters ? Math.max(least, Math.min(190, room / cols.length)) : Math.max(8, Math.min(24, room / cols.length));
  shape.ch = shape.letters ? 40 : 22;
  shape.head = shape.letters ? 44 : shape.cw >= 14 ? 130 : 26;
  $('size').style.width = shape.label + shape.cw * cols.length + 'px';
  $('size').style.height = shape.head + shape.ch * rows.length + 6 + 'px';
  // A short map needs no scroll area. The rest of the page moves up instead.
  box.style.height = `min(${shape.head + shape.ch * rows.length + 22}px, ${innerWidth > 1080 ? '68vh' : '60vh'})`;
  shape.width = box.clientWidth;
  shape.height = box.clientHeight;
  const scale = devicePixelRatio || 1;
  Object.assign($('ink'), { width: shape.width * scale, height: shape.height * scale });
  Object.assign($('ink').style, { width: shape.width + 'px', height: shape.height + 'px' });
  paint();
};
const fit = (pen, text, width) => {
  if (pen.measureText(text).width <= width) return text;
  let n = text.length;
  while (n > 1 && pen.measureText(text.slice(0, n) + '…').width > width) n--;
  return text.slice(0, n) + '…';
};
const paint = () => {
  const pen = $('ink').getContext('2d'), { label, head, cw, ch, width, height, letters } = shape, { rows, cols, cursor, picked } = view;
  const { letters: signs, ink: hue } = SHOWS[view.lens], { lens } = view;
  const { scrollLeft: left, scrollTop: top } = $('grid'), scale = devicePixelRatio || 1;
  pen.setTransform(scale, 0, 0, scale, 0, 0);
  pen.fillStyle = ink.panel;
  pen.fillRect(0, 0, width, height);
  pen.textBaseline = 'middle';
  const r0 = Math.floor(top / ch), r1 = Math.min(rows.length, Math.ceil((top + height - head) / ch));
  const c0 = Math.floor(left / cw), c1 = Math.min(cols.length, Math.ceil((left + width - label) / cw));
  const [cr, cc] = cursor, isPicked = (r, c) => picked && rows[r] === picked.l && (picked.s == null || (cols[c]?.s === picked.s && cols[c].g === picked.g));
  const x = c => label + c * cw - left, y = r => head + r * ch - top;
  pen.save();
  pen.beginPath(); pen.rect(label, head, width, height); pen.clip();
  pen.fillStyle = ink.well;
  if (cr >= 0) pen.fillRect(label, y(cr), width, ch);
  if (cc >= 0) pen.fillRect(x(cc), head, cw, Math.min(height, rows.length * ch));
  const [full, onFull, pale, edge, dark] = lens === 'control' ? ['c3', 'panel', 'amber-bg', 'amber-line', 'amber'] : ['teal', 'panel', 'teal-bg', 'teal-line', 'teal'];
  const gap = cw < 10 ? .5 : 1.5;
  /** A mark in the top right corner, whose tip is at x and y. */
  const corner = (x, y, size) => {
    pen.beginPath(); pen.moveTo(x - size, y); pen.lineTo(x, y); pen.lineTo(x, y + size); pen.closePath();
    pen.fillStyle = ink.amber; pen.fill(); pen.strokeStyle = ink.panel; pen.lineWidth = 1; pen.stroke();
  };
  for (let r = r0; r < r1; r++) for (let c = c0; c < c1; c++) {
    const l = rows[r], { s, g } = cols[c];
    if (letters) {
      if (isPicked(r, c)) { pen.fillStyle = ink['amber-bg']; pen.fillRect(x(c) + 2, y(r) + 2, cw - 4, ch - 4); pen.strokeStyle = ink.amber; pen.lineWidth = 2; pen.strokeRect(x(c) + 2, y(r) + 2, cw - 4, ch - 4); }
      pen.font = `600 12px ${ink.sans}`; pen.textAlign = 'center';
      signs.forEach(([letter, , bit], i) => {
        const { kind } = model.kind(l, s, g, bit, lens), bx = x(c) + 8 + i * 25, by = y(r) + 9;
        pen.globalAlpha = view.only && !(view.only & bit) ? .25 : 1;
        pen.setLineDash(kind === 'set' ? [3, 2.5] : []);
        pen.lineWidth = 1.5;
        pen.beginPath(); pen.roundRect(bx, by, 22, 22, 4);
        if (kind === 'has') { pen.fillStyle = ink[full]; pen.fill(); }
        if (kind === 'some') { pen.fillStyle = ink[pale]; pen.fill(); pen.strokeStyle = ink[edge]; pen.stroke(); }
        if (kind === 'set') { pen.strokeStyle = ink[dark]; pen.stroke(); }
        pen.fillStyle = kind === 'none' ? ink.line : kind === 'has' ? ink[onFull] : ink[dark];
        pen.fillText(kind === 'none' ? '·' : letter, bx + 11, by + 11.5);
      });
      pen.setLineDash([]); pen.globalAlpha = 1;
      if (MAY_GAIN.has(lens) && model.couldGain(l, s, g, lens)) corner(x(c) + 8 + signs.length * 25, y(r) + 9, 11);
      if (lens === 'future' && misses(l, s, g)) corner(x(c) + 8 + signs.length * 25, y(r) + 9, 11);
    } else {
      const { now, most } = model.level(l, s, g, lens), w = Math.min(cw, 24) - gap * 2, t = ch - gap * 2;
      if (view.only && !model.can(l, s, g, view.only, lens)) continue;
      const marked = MAY_GAIN.has(lens) ? model.couldGain(l, s, g, lens) : lens === 'future' && misses(l, s, g);
      if (!most) { if (marked) corner(x(c) + gap + w, y(r) + gap, Math.min(w, 9)); continue; }
      // The edge is what SET ROLE adds.
      pen.fillStyle = ink[hue + most];
      pen.fillRect(x(c) + gap, y(r) + gap, w, t);
      if (now < most) { const e = cw < 10 ? 1.5 : 2.5; pen.fillStyle = now ? ink[hue + now] : ink.panel; pen.fillRect(x(c) + gap + e, y(r) + gap + e, w - 2 * e, t - 2 * e); }
      if (marked) corner(x(c) + gap + w, y(r) + gap, Math.min(w, 9));
      if (isPicked(r, c) && picked.s != null) { pen.strokeStyle = ink.amber; pen.lineWidth = 2.5; pen.strokeRect(x(c), y(r), cw, ch); }
    }
  }
  if (cr >= 0 && cc >= 0) { pen.strokeStyle = ink.ink; pen.lineWidth = 1.5; pen.strokeRect(x(cc) + .5, y(cr) + .5, cw - 1, ch - 1); }
  pen.restore();
  // The names stay in place while the rest scrolls.
  pen.save();
  pen.beginPath(); pen.rect(0, head, label, height); pen.clip();
  pen.textAlign = 'left';
  for (let r = r0; r < r1; r++) {
    const isOn = picked?.l === rows[r];
    if (r === cr || isOn) { pen.fillStyle = isOn ? ink['amber-bg'] : ink.well; pen.fillRect(0, y(r), label, ch); }
    pen.fillStyle = ink.ink; pen.font = `${isOn || r === cr ? 600 : 500} ${letters ? 14 : 13}px ${ink.sans}`;
    pen.fillText(fit(pen, model.names[rows[r]], label - 22), 14, y(r) + ch / 2 + 1);
  }
  pen.restore();
  pen.save();
  pen.beginPath(); pen.rect(label, 0, width, head); pen.clip();
  for (let c = c0; c < c1; c++) {
    const name = cols[c].g == null ? model.schemas[cols[c].s].name : tableName(cols[c].s, cols[c].g);
    if (c === cc) { pen.fillStyle = ink.well; pen.fillRect(x(c), 0, cw, head); }
    pen.fillStyle = ink.ink; pen.font = `${c === cc ? 600 : 500} 13px ${ink.sans}`;
    if (letters) { pen.fillText(fit(pen, name, cw - 14), x(c) + 8, head / 2 + 1); continue; }
    if (cw < 14) continue;
    pen.save(); pen.translate(x(c) + cw / 2 + 1, head - 8); pen.rotate(-Math.PI / 2); pen.fillText(fit(pen, name, head - 14), 0, 0); pen.restore();
  }
  if (!letters && cw < 14 && cc >= 0 && cols[cc]) {
    const name = placeName(cols[cc]); pen.font = `600 13px ${ink.sans}`;
    const w = pen.measureText(name).width; pen.fillStyle = ink.ink;
    pen.fillText(name, Math.max(label + 6, Math.min(width - w - 8, x(cc) - w / 2)), head / 2 + 1);
  }
  pen.restore();
  pen.strokeStyle = ink.line; pen.lineWidth = 1;
  pen.beginPath(); pen.moveTo(0, head - .5); pen.lineTo(width, head - .5); pen.moveTo(label - .5, 0); pen.lineTo(label - .5, height); pen.stroke();
  if (!rows.length || !cols.length) { pen.fillStyle = ink.soft; pen.font = `15px ${ink.sans}`; pen.fillText('Nothing matches.', 14, head + 30); }
};
const inWords = (l, { s, g }) => {
  if (model.logins[l].superuser) return 'everything, as a superuser';
  const { lens } = view, isCounted = !model.vague && lens !== 'control';
  const all = choices(lens);
  const words = all.map(([verb, bit]) => ({ verb, ...model.kind(l, s, g, bit, lens) })).filter(({ kind }) => kind !== 'none').map(({ verb, kind, n, of, columns }) =>
    verb + (kind === 'set' ? ' after SET ROLE' : '') + (isCounted && n < of ? ` ${n} of ${of}` : '') + (columns ? ' (some columns)' : ''));
  return (recorded() ? recorded().tag + ', ' : '') + (words.join(', ') || 'nothing') + (MAY_GAIN.has(lens) && model.couldGain(l, s, g, lens) ? '. It could give itself more' : lens === 'future' && misses(l, s, g) ? '. It has access today, but not to every new table by the listed creators' : '');
};
const say = () => {
  const [r, c] = view.cursor, l = view.rows[r], place = view.cols[c];
  $('says').textContent = l != null && place ? `${model.names[l]} on ${placeName(place)}: ${inWords(l, place)}.` : l != null ? `${model.names[l]}: Enter or click lists its access`
    : place ? `${placeName(place)}${place.g == null ? ': Enter or click opens it' : ''}` : 'Point at a square to see what it means, or click it to see why.';
};
/** Brings the row or square under the cursor into view. */
const reveal = () => {
  const [r, c] = view.cursor, box = $('grid'), { label, head, cw, ch, width, height } = shape;
  if (r >= 0) box.scrollTop = Math.max(r * ch - (height - head - ch), Math.min(box.scrollTop, r * ch));
  if (c >= 0) box.scrollLeft = Math.max(c * cw - (width - label - cw), Math.min(box.scrollLeft, c * cw));
};
const move = (r, c) => {
  view.cursor = [Math.max(-1, Math.min(view.rows.length - 1, r)), Math.max(-1, Math.min(view.cols.length - 1, c))];
  say();
  paint();
};
const spot = ({ clientX, clientY }) => {
  const box = $('grid').getBoundingClientRect(), px = clientX - box.left, py = clientY - box.top, { label, head, cw, ch } = shape;
  const c = px < label ? -1 : Math.floor((px - label + $('grid').scrollLeft) / cw), r = py < head ? -1 : Math.floor((py - head + $('grid').scrollTop) / ch);
  return r < view.rows.length && c < view.cols.length ? [r, c] : null;
};
const enter = () => {
  const [r, c] = view.cursor, l = view.rows[r], place = view.cols[c];
  if (l != null && place) view.picked = { l, ...place };
  else if (l != null) view.picked = { l };
  else if (place && place.g == null) { Object.assign(view, { schema: place.s, picked: null }); arrange(); }
  drawWhy();
  say();
  paint();
};
$('grid').addEventListener('pointermove', event => { const at = spot(event); if (at && at.join() !== view.cursor.join()) move(...at); });
$('grid').addEventListener('click', event => {
  const at = spot(event);
  if (!at) return;
  move(...at);
  enter();
  if ($('why').getBoundingClientRect().top > innerHeight * .8) $('why').scrollIntoView({ block: 'nearest' });
});
$('grid').addEventListener('scroll', () => paint());
$('grid').addEventListener('keydown', event => {
  const step = { ArrowLeft: [0, -1], ArrowRight: [0, 1], ArrowUp: [-1, 0], ArrowDown: [1, 0], PageUp: [-15, 0], PageDown: [15, 0] }[event.key];
  if (event.key === 'Enter' || event.key === ' ') enter();
  else if (event.key === 'Escape' && view.schema != null) back();
  else if (step) {
    move(view.cursor[0] + step[0], view.cursor[1] + step[1]);
    reveal();
  } else return;
  event.preventDefault();
});
const watchMap = new ResizeObserver(() => { if (model && tab === 'map' && $('grid').clientWidth !== shape.width) { layout(); drawKey(); } });
watchMap.observe($('grid'));
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => { mixInks(); if (model) paint(); });

/** The roles that one role belongs to, from left to right. Only those that matter, when there are many. */
const drawWeb = (role, paths) => {
  const on = new Set(paths.flatMap(path => path.slice(1).map((name, i) => path[i] + '\n' + name)));
  // With ADMIN alone, a member hands the role out and can't use it.
  const reach = new Set([role]), edges = [], isUsed = ({ inherit, set }) => inherit || set;
  for (const member of reach) for (const edge of model.parents.get(member) ?? []) { edges.push(edge); if (isUsed(edge)) reach.add(edge.role); }
  if (!edges.length) return h('p.soft', {}, `${role} is in no other role.`);
  const lit = edges.filter(({ member, role }) => on.has(member + '\n' + role)), max = 10;
  const shown = edges.length <= max ? edges : lit.length && lit.length <= max ? lit : null;
  if (!shown) return h('p.soft', {}, `It can act as ${reach.size - 1} other roles, too many to draw. Choose a square to see the way to it.`);
  const depth = new Map([[role, 0]]);
  for (let again = true, n = 0; again && n < 20; n++) {
    again = false;
    for (const { member, role } of shown) if (depth.has(member) && (depth.get(role) ?? 0) <= depth.get(member)) { depth.set(role, depth.get(member) + 1); again = true; }
  }
  const levels = [];
  for (const [name, level] of depth) (levels[level] ??= []).push(name);
  const wide = name => Math.max(50, name.length * 7.4 + 18), gap = 32, tall = 30, line = 44, height = Math.max(...levels.map(({ length }) => length)) * line, at = new Map();
  let x = 1;
  for (const names of levels) {
    names.forEach((name, i) => at.set(name, { x, y: (height - names.length * line) / 2 + i * line + (line - tall) / 2, w: wide(name) }));
    x += Math.max(...names.map(wide)) + gap;
  }
  const make = (tag, attributes, ...children) => {
    const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [key, value] of Object.entries(attributes)) el.setAttribute(key, value);
    el.append(...children);
    return el;
  };
  const width = x - gap + 1, isOn = ({ member, role }) => on.has(member + '\n' + role);
  const web = make('svg', { viewBox: `0 0 ${width} ${height}`, class: 'web', role: 'img', 'aria-label': shown.map(edge => `${edge.member} is in ${edge.role}${edge.inherit ? '' : edge.set ? ' but must use SET ROLE' : ' only to hand it out'}`).join('. ') });
  web.style.maxWidth = width + 'px';
  for (const edge of [...shown].sort((a, b) => isOn(a) - isOn(b))) {
    const from = at.get(edge.member), to = at.get(edge.role), x1 = from.x + from.w, y1 = from.y + tall / 2, y2 = to.y + tall / 2, bend = (to.x - x1) / 2;
    web.append(make('path', { d: `M${x1} ${y1}C${x1 + bend} ${y1} ${to.x - bend} ${y2} ${to.x} ${y2}`, class: `${isOn(edge) ? 'on' : ''} ${isUsed(edge) ? edge.inherit ? '' : 'off' : 'admin'}` }));
  }
  for (const [name, { x, y, w }] of at) web.append(make('g', { class: paths.some(path => path.includes(name)) ? 'on' : '' },
    make('rect', { x, y, width: w, height: tall, rx: 5 }), make('text', { x: x + w / 2, y: y + tall / 2 + 4.5, 'text-anchor': 'middle' }, name)));
  return h('div', {}, web, shown.some(edge => isUsed(edge) && !edge.inherit) && h('p.small.soft', {}, 'A dashed line means that SET ROLE is needed first.'),
    !shown.every(isUsed) && h('p.small.soft', {}, 'A dotted line means ADMIN: it can hand the role out, but doesn’t have it.'),
    shown !== edges && h('p.small.soft', {}, `It can act as ${reach.size - 1} roles in all.`));
};
const because = ({ path, set, kind }) => {
  const last = path.at(-1), self = path.length === 1;
  const text = { owner: self ? 'as the owner' : `through ${last}, the owner`, predefined: `through ${last}, which PostgreSQL defines`, public: 'granted to PUBLIC, so every role has it' }[kind] ?? (self ? 'granted directly' : `through ${last}`);
  return set ? `${text}, after SET ROLE ${set}` : text;
};
const through = ({ path, set }) => (path.length === 1 ? 'by itself' : `through ${path.at(-1)}`) + (set ? `, after SET ROLE ${set}` : '');
const rights = (l, place, lens = view.lens) => h(lens === 'control' ? 'span.rights.c' : 'span.rights', { 'aria-hidden': true }, SHOWS[lens].letters.map(([letter, , bit]) => {
  const { kind } = model.kind(l, place.s, place.g, bit, lens);
  return h('span.right.' + kind, {}, kind === 'none' ? '·' : letter);
}));
const capital = text => text.replace(/^./, first => first.toUpperCase());
const MANY = 60;
const list = (items, one) => h('div.reach', {}, items.slice(0, MANY).map(one), items.length > MANY && h('p.small.soft', {}, `${items.length - MANY} more are on the map.`));
const few = (names, max = 6) => names.length <= max ? and(names) : `${names.slice(0, max).join(', ')} and ${names.length - max} more`;
const plural = (n, one, many = one + 's') => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const pick = picked => { view.picked = picked; drawWhy(); paint(); };
const reason = (what, why) => h('div', {}, h('p', {}, what), h('p.small.soft', {}, capital(why)));
const NEEDS = { usage: 'Whoever gets it also needs USAGE on the schema', privileges: 'It only gives USAGE on the schema, so it helps whoever has privileges on what is in it' };
const handOver = ({ role, others, path, createrole, via, set, needs, creates }) => {
  const who = createrole ? `${path.at(-1)} has CREATEROLE` : path.length === 1 && !via ? 'it has ADMIN on it' : `${path.at(-1)} has ADMIN on it`;
  return [`Can give ${role} to ${others ? 'others' : 'itself or others'}`, [who, via && `after giving itself ${via}`, set && `after SET ROLE ${set}`].filter(Boolean).join(', ') + (creates ? '. It lets them create tables and functions here' : '') + (NEEDS[needs] ? `. ${NEEDS[needs]}` : '')];
};
/** What the login controls in a place. */
const drawControl = (s, g, { owns, ownsSchema, creates, grantsUsage, grantsCreate, grants, hands }) => {
  const names = some => g == null && some.length === model.placesOf(s, view.lens === 'future' ? 'access' : view.lens).length ? view.lens === 'control' || view.lens === 'functions' ? 'everything here' : 'every table' : and(some.map(g => tableName(s, g)));
  const shown = [
    ownsSchema && reason('Owns the schema. It can drop what is in it, and decide who may use it.', through(ownsSchema)),
    ...owns.map(owned => reason(`Owns ${names(owned.places)}. It can change or drop that, and give anyone access.`, through(owned))),
    creates && reason('Can create tables and functions here.', through(creates)),
    grantsUsage && reason('Can let others use the schema. That helps whoever has privileges on what is in it.', `with a grant option, ${through(grantsUsage)}`),
    grantsCreate && reason('Can let others create tables and functions here.', `with a grant option, ${through(grantsCreate)}`),
    ...grants.map(grant => reason(`Can let others ${and(verbs(grant.mask))} ${grant.columns ? 'some columns of ' : ''}${names(grant.places)}.`, `with a grant option, ${through(grant)}`)),
    ...hands.slice(0, 5).map(hand => reason(...handOver(hand))),
    hands.length > 5 && h('p.small.soft', {}, `It can also hand out ${plural(hands.length - 5, 'other role')} with access here.`),
  ].filter(Boolean);
  return shown.length > 0 && [h('h3', {}, 'Control'), h('div.routes', {}, shown)];
};
/** Those who can create a table here, but have no column for it. */
const drawOthers = s => {
  const { count, names } = model.schemas[s].otherCreators;
  return !model.vague && h('p.small.soft', {}, count > 0 && `${few([...names, ...Array(count - names.length).fill('')])} can create tables here too. No default privileges apply to ${count === 1 ? 'it' : 'them'}, so nobody else is granted anything on those tables. Members of the creator, and of roles like pg_read_all_data, may still have access. `,
    'Superusers can create tables anywhere.');
};
/** What the login gets when a table is created here next. */
const drawFuture = (l, s) => {
  const next = model.placesOf(s, 'future');
  if (!next.length) return model.schemas[s].otherCreators.count > 0 ? [h('h3', {}, 'When a table is created'), drawOthers(s)] : null;
  return [h('h3', {}, 'When a table is created'), h('div.reach.still', {}, next.map(g => h('div', {}, rights(l, { s, g }, 'future'),
    h('span', {}, `by ${model.schemas[s].places[g].owner}`, misses(l, s, g) && h('small.takes', {}, 'No access, unlike today’s tables'))))), drawOthers(s)];
};
/** An owner, whose rights a function runs with. */
const ownerName = owner => owner + (model.logins.some(({ name, superuser }) => superuser && name === owner) ? ' (a superuser)' : '');
const SUPER = 'A superuser skips every permission check. No grant or revoke changes what it can do.';
/** What the panel shows waits for an answer, unless something else was chosen since. */
let asking = 0;
const drawWhy = async () => {
  const { picked, lens } = view, shown = model, asked = ++asking, parts = [];
  let answer;
  if (picked && !model.logins[picked.l].superuser) {
    try { answer = await model.why(picked.l, lens, picked.s, picked.g); } catch (error) {
      if (asked === asking) $('why').replaceChildren(h('div.detail', {}, h('p.note.warn', {}, error.message)));
      return;
    }
    if (asked !== asking || shown !== model) return;
  }
  if (picked?.s != null) {
    const { l, s, g } = picked, login = model.names[l], isSuper = model.logins[l].superuser, { places } = model.schemas[s];
    const { reasons = [], control, blocked, superuser } = answer ?? {}, wanted = model.placesOf(s, lens);
    const controls = control && drawControl(s, places[g]?.future ? null : g, control);
    const paths = lens !== 'control' ? reasons.map(({ path }) => path) : !control ? []
      : [...control.owns, control.ownsSchema, control.creates, control.grantsUsage, control.grantsCreate, ...control.grants, ...control.hands.filter(({ via, createrole }) => !via && !createrole).map(({ role, path }) => ({ path: [...path, role] }))].filter(Boolean).map(({ path }) => path);
    const hidden = reasons.length > 0 && [...new Set(reasons.flatMap(({ places }) => places))].filter(g => places[g].rowSecurity);
    const uses = lens !== 'control' && [
      h('div.routes', {}, reasons.map(({ mask, places: some, ...why }) => reason(
        [`${model.vague ? 'Granted:' : 'Can'} ${and(verbs(mask))}`, why.kind === 'columns' && ' some columns of', g == null && ` ${lens === 'future' ? `new tables by ${few(some.map(g => places[g].owner))}` : model.vague ? `some or all ${and([...new Set(some.map(g => tableName(s, g)))])}` : some.length === wanted.length && (lens !== 'functions' || some.length > 1) ? 'everything' : and(some.map(g => tableName(s, g)))}`, !!(mask & BITS.AS_OWNER) && `, with the rights of ${and([...new Set(some.map(g => ownerName(places[g].owner)))])}`], because(why)))),
      !reasons.length && !isSuper && !superuser && h('p.soft', {}, 'No access.'),
      blocked && h('p.note', {}, 'It holds privileges here, but can’t use them without USAGE on the schema.'),
      reasons.some(({ mask }) => mask & BITS.IN_TRIGGERS) && h('p.note', {}, 'That also takes TRIGGER on a table. Once a trigger is there, it runs for whoever changes the table, with or without EXECUTE on the function.'),
      reasons.some(({ mask, places: some }) => mask & BITS.USAGE && some.some(g => places[g].type === 'foreign_servers')) && h('p.note', {}, 'With a foreign server it can create user mappings for itself, and foreign tables where it may create tables. Reading a foreign table that is there takes SELECT on the table only.'),
      reasons.some(({ mask, places: some }) => mask & BITS.USAGE && some.some(g => places[g].type === 'foreign_data_wrappers')) && h('p.note', {}, 'With a foreign-data wrapper it can create foreign servers.'),
      hidden.length > 0 && h('p.note', {}, `Row security may hide some rows of ${and(hidden.map(g => tableName(s, g)))}.`),
      reasons.length > 0 && h('p.small.soft', {}, 'These are the shortest reasons. Taking one away may leave another.'),
    ];
    parts.push(h('div', {}, h('h2', {}, login), h('p.soft', {}, 'on ' + placeName(picked), recorded() && `, ${recorded().tag}`)),
      isSuper ? h('p.note.warn', {}, SUPER) : drawWeb(login, paths),
      superuser && h('p.note.warn', {}, `After SET ROLE ${superuser} it is a superuser, and can do anything.`),
      uses, lens === 'future' && drawOthers(s), controls || (lens === 'control' && !isSuper && h('p.soft', {}, 'No control over it.')), lens === 'access' && g == null && !isSuper && drawFuture(l, s),
      h('div.actions', {}, view.schema == null && model.placesOf(s, lens).length > 1 && h('button', { type: 'button', onclick: () => { view.schema = s; arrange(); } }, `Open ${model.schemas[s].name}`),
        h('button', { type: 'button', onclick: () => pick({ l }) }, `All access of ${login}`)));
  } else if (picked) {
    const { l } = picked, login = model.names[l], places = model.schemas.map((_, s) => s).filter(s => model.logins[l].reach[s] && model.level(l, s, null, lens).most);
    places.sort((a, b) => model.level(l, b, null, lens).most - model.level(l, a, null, lens).most || a - b);
    const { hands = [], ownsDatabase, reasons = {} } = answer ?? {}, direct = hands.filter(({ via }) => !via);
    const real = model.schemas.filter(({ isOutside }) => !isOutside).length, within = places.filter(s => !model.schemas[s].isOutside).length;
    const say = { access: () => `Reaches ${plural(places.length, 'schema')} of ${real}, and can change rows in ${places.filter(s => model.level(l, s).most > 1).length}.`,
      control: () => places.length ? `Has some control over ${plural(within, 'schema')} of ${real}${within < places.length ? ', and over foreign servers' : ''}.` : hands.length ? 'Owns nothing here. The roles it can hand out give no access to what is here now.' : 'Owns nothing here, and can’t give others access to anything.',
      functions: () => places.length && !within ? 'Can use foreign servers or wrappers, but can’t call any functions.' : places.length ? `Can call functions in ${plural(within, 'schema')} of ${real}, and with their owner’s rights in ${places.filter(s => model.level(l, s, null, lens).most > 2).length}.` : 'Can’t call any functions or use foreign servers.',
      future: () => places.length ? `Can use new tables by listed creators in ${plural(places.length, 'schema')} of ${real}.` : 'Gets no access to new tables by the listed creators.' }[lens];
    const why = s => lens === 'control' ? inWords(l, { s, g: null }) : [...new Set((reasons[s] ?? []).map(because))].join('; ');
    parts.push(h('h2', {}, login), recorded() && h('p.soft', {}, capital(recorded().tag)), model.logins[l].superuser ? h('p.note.warn', {}, SUPER) : [h('p', {}, say()), drawWeb(login, []),
      ownsDatabase && h('p.note', {}, 'It owns the database, so it can drop it and create schemas in it.'),
      direct.length > 0 && [h('h3', {}, `Can hand out ${plural(direct.length, 'role')}`), h('p', {}, few(direct.map(({ role }) => role)) + '.'),
        h('p.small.soft', {}, direct.every(({ others }) => others) ? 'Only to others.' : `It can give them to itself too, and then has their access${hands.length > direct.length ? ` and can hand out ${plural(hands.length - direct.length, 'more role')}` : ''}.`)],
      list(places, s => h('button', { type: 'button', onclick: () => pick({ l, s, g: null }) }, rights(l, { s, g: null }), h('span', {}, model.schemas[s].name, h('small', {}, why(s)))))]);
  } else if (view.schema != null) {
    const s = view.schema, { name, owner, create, places } = model.schemas[s], count = level => model.names.filter((_, l) => model.level(l, s, null, lens).most >= level).length;
    const words = { access: `have access. ${count(2)} can change rows and ${count(3)} can delete or truncate`, control: `have some control over it. ${count(3)} own ${model.schemas[s].isOutside ? 'some of it' : 'the schema or something in it'}`, functions: model.schemas[s].isOutside ? 'can use some of it' : `can call something here. ${count(3)} can call a function with its owner’s rights`, future: 'get access to a new table by at least one listed creator' }[lens];
    parts.push(h('h2', {}, name), h('p', {}, `${count(1)} of ${model.logins.length} logins ${words}.`),
      lens === 'future' ? [h('p.soft', {}, 'Default privileges belong to whoever creates a table, so each creator has a column. The owner of the schema, owners of its tables and roles with default privileges are listed.'), drawOthers(s)]
        : !model.vague && h('p.small.soft', {}, 'What has the same owner and grants shares a column.'),
      (owner != null || model.schemas[s].isOutside) && h('dl.facts', {}, owner != null && [h('dt', {}, 'Owner'), h('dd', {}, owner), h('dt', {}, 'Can create'), h('dd', {}, few(create.map(role => role ?? 'PUBLIC')) || 'nobody')],
        model.placesOf(s, lens).map(g => [h('dt', {}, places[g].future ? 'New tables' : places[g].count === 1 ? THINGS[places[g].type] : plural(places[g].count, THINGS[places[g].type])),
          h('dd', {}, places[g].future ? [places[g].owner, h('span.soft', {}, places[g].grants.some(({ role }) => role !== places[g].owner) ? ' gives ' + few(places[g].grants.filter(({ role }) => role !== places[g].owner).map(({ role, privileges }) => `${role ?? 'PUBLIC'} ${and(privileges.map(name => name.toLowerCase()))}`)) : ' grants nobody else anything')] : [tableName(s, g), h('span.soft', {}, `, owned by ${places[g].owner}${places[g].asOwner ? ', whose rights it runs with' : ''}`)])])));
  } else {
    const at = { access: 2, control: 3, future: 1, functions: 3 }[lens], what = { functions: 'can call functions with their owner’s rights in', access: 'can change rows in', control: 'owns something in', future: 'can use new tables by a listed creator in' }[lens];
    const real = model.schemas.filter(({ isOutside }) => !isOutside).length;
    const wide = [...model.logins.keys()].map(l => ({ l, n: model.all(l) ? real : Object.keys(model.logins[l].reach).filter(s => !model.schemas[s].isOutside && model.level(l, s, null, lens).most >= at).length })).filter(({ n }) => n).sort((a, b) => b.n - a.n).slice(0, 8);
    // Granted to PUBLIC, which is what PostgreSQL does unless told otherwise.
    const open = lens === 'functions' ? model.schemas.flatMap(({ places }, s) => places.filter(({ uses, grants }) => uses & BITS.AS_OWNER && grants.some(({ role }) => role == null)).map(({ count, owner }) => ({ s, n: count, owner }))).sort((a, b) => b.n - a.n) : [];
    const lost = lens === 'future' ? model.schemas.map((_, s) => ({ s, n: model.logins.filter((_, l) => !model.all(l) && misses(l, s, null)).length })).filter(({ n }) => n).sort((a, b) => b.n - a.n) : [];
    parts.push(lost.length > 0 && [h('h3', {}, 'New tables that some can’t use'), h('p.small.soft', {}, 'They have access to today’s tables here, but none on the next one by at least one of the listed creators.'),
      list(lost.slice(0, 8), ({ s, n }) => h('button', { type: 'button', onclick: () => { Object.assign(view, { schema: s, picked: null }); arrange(); } }, h('b', {}, n), h('span', {}, model.schemas[s].name, h('small', {}, `${plural(n, 'login')} would have to be given access`))))],
      open.length > 0 && [h('h3', {}, 'Run as their owner, for anyone'), h('p.small.soft', {}, 'PUBLIC may call these SECURITY DEFINER functions, so every login that may use the schema can.'),
        list(open, ({ s, n, owner }) => h('button', { type: 'button', onclick: () => { Object.assign(view, { schema: s, picked: null }); arrange(); } }, h('b', {}, n), h('span', {}, model.schemas[s].name, h('small', {}, `with the rights of ${ownerName(owner)}`))))],
      h('h3', {}, { functions: 'Who calls the most with owners’ rights', access: 'Who can change the most', control: 'Who owns the most', future: 'Who gets the most' }[lens]), list(wide, ({ l, n }) => h('button', { type: 'button', onclick: () => { move(view.rows.indexOf(l), -1); pick({ l }); reveal(); } },
      h('b', {}, n), h('span', {}, model.names[l], h('small', {}, model.logins[l].superuser ? 'superuser' : `${what} ${n} of ${plural(real, 'schema')}`)))),
      h('p.soft', {}, 'Click a square to see why. Click a login to list all its access, or a schema to open it.'),
      model.shutOut.length > 0 && h('p.small.soft', {}, `Not shown, because they may not connect to this database: ${few(model.shutOut)}.`));
  }
  $('why').replaceChildren(h('div.detail', {}, parts.flat(2).filter(Boolean)));
};
const drawSources = () => {
  me.databases.forEach((title, i) => { sources['db' + i] ??= { title, path: '_databases/' + i }; });
  $('source').replaceChildren(...Object.entries(sources).map(([value, { title, model }]) => h('option', { value, selected: value === view.source }, title + (model?.recorded ? ` (${RECORDED[model.recorded.state].tag})` : ''))));
  $('source').parentElement.hidden = !Object.keys(sources).length;
};
const drawMap = () => {
  if (model) { layout(); return; }
  if (view.source) return;
  mixInks();
  drawSources();
  const [first] = Object.keys(sources);
  if (first) openSource(first);
  else $('map-missing').replaceChildren(h('div.panel.empty', {}, h('h2', {}, 'No database to show'), h('p', {}, 'Start ', h('code', {}, 'pgroles ui --database-url …'), ' to see who has access to a database. It only reads the catalogs, so any role that may connect will do.'),
    h('p.soft', {}, 'Or open a review file, to see the access there would be once its plan has run.')));
};
/** Goes to a schema on the map, when a policy names it. */
const showSchema = name => {
  const s = model.schemas.findIndex(schema => schema.name === name && !schema.isOutside);
  if (s < 0) return;
  Object.assign(view, { schema: s, picked: null, role: '', place: '', only: 0 });
  for (const id of ['find-role', 'find-place']) $(id).value = '';
  drawLens();
  openTab('map');
  arrange();
};
const typed = key => event => { view[key] = event.target.value.trim(); if (model) arrange(); };
$('find-role').oninput = typed('role');
$('find-place').oninput = typed('place');
$('order').onchange = typed('order');
$('lens').append(...Object.entries(SHOWS).map(([value, { title }]) => h('option', { value }, title)));
$('lens').onchange = event => { Object.assign(view, { lens: event.target.value, only: 0 }); if (view.picked?.g != null) view.picked.g = null; drawLens(); arrange(); };
$('source').onchange = event => openSource(event.target.value);
$('only').onchange = event => { view.only = +event.target.value; arrange(); };
$('open-file').onclick = () => $('file').click();
$('file').onchange = async event => {
  const [file] = event.target.files;
  if (!file) return;
  try {
    sources.file = { title: file.name, model: new Shown(await call('POST', '_reviews', JSON.parse(await file.text()))) };
    view.source = 'file';
    drawSources();
    openSource('file');
  } catch (error) { tell(error instanceof SyntaxError ? 'This is not a JSON file.' : error.message); }
  event.target.value = '';
};
const drawKey = () => {
  const { levels, letters, ink: hue, corner } = SHOWS[view.lens], swatch = (name, text) => h('span', {}, h('i.' + name), text);
  const letter = (kind, text) => h('span', {}, h('b.right.' + kind, {}, letters[0][0]), text);
  $('key').className = 'key ' + hue;
  $('key').replaceChildren(...(shape.letters
    ? [h('span', {}, letters.map(([sign, verb]) => `${sign} ${verb}`).join(', ')), model.vague ? letter('some', 'on some or all tables') : [letter('has', 'on all of it'), letter('some', 'on part of it')], letter('set', 'after SET ROLE')].flat()
    : [...levels.map((text, i) => swatch('k' + (i + 1), text)), swatch('edge', 'the edge is what SET ROLE adds')]), ...(corner && !model.vague ? [swatch('corner', corner)] : []));
};
