import { useEffect, useMemo, useRef, useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/router'
import { Dialog, Modal, ModalOverlay } from 'react-aria-components'
import {
  IconAlertTriangle,
  IconArrowLeft,
  IconChevronRight,
  IconFileUpload,
  IconLoader2,
  IconNetwork,
  IconPlayerPlay,
  IconZoomIn,
  IconZoomOut,
  IconX,
} from '@tabler/icons-react'

import {
  DEFAULT_PG_MAJOR_VERSION,
  PG_MAJOR_VERSION_CHOICES,
  analyzeRequest,
  describeChange,
  explorerImport,
  foldRecordedPhaseReachability,
  groupConnections,
  loadAnalyzer,
  readableWasmError,
  reviewArtifactImport,
  validateReviewArtifactFileSize,
  validateSnapshotFileSize,
} from '@/lib/pgrolesExplorer.mjs'
import { explorerScenarios, getExplorerScenario } from '@/lib/explorerScenarios.mjs'
import { PageButtons } from '@/components/PageButtons'
import { PolicyAuthoring } from '@/components/PolicyAuthoring'
import { ChangeSummary, PhaseChanges, RecordedChanges } from '@/components/RecordedChanges'

const DEFAULT_SCENARIO = explorerScenarios[0]
const ERROR_TITLES = {
  import: 'Import failed',
  load: 'Analyzer unavailable',
  analysis: 'Analysis failed',
}
const VARIANT_OVERRIDES = ['executor', 'pg_major_version', 'authority_graph_complete']

function humanize(value = '') {
  return value
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replaceAll('_', ' ')
    .replace(/^./, (letter) => letter.toUpperCase())
}

function variantCases(scenario) {
  return (scenario.cases ?? []).filter((scenarioCase) => VARIANT_OVERRIDES.some((key) => Object.hasOwn(scenarioCase.requestOverrides ?? {}, key)))
}

function PhaseTimeline({ phases, focusPhase }) {
  if (!phases?.length) {
    return <p className="text-sm text-muted-foreground">No changes remain in this reconciliation mode.</p>
  }
  return (
    <ol className="relative ml-2 border-l border-stone-300 dark:border-stone-700">
      {phases.map((phase, index) => (
        <li key={`${phase.phase}-${index}`} className="relative pb-7 pl-7 last:pb-0">
          <span className="absolute top-1 -left-2 flex size-4 items-center justify-center rounded-full bg-amber-500 ring-4 ring-stone-100 dark:ring-stone-950" />
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="m-0 text-base font-semibold">{humanize(phase.phase)}</h3>
            <span className="text-xs text-muted-foreground">{phase.changes.length} change{phase.changes.length === 1 ? '' : 's'}</span>
          </div>
          <PhaseChanges changes={phase.changes} />
          <details open={phase.phase === focusPhase} className="mt-2 rounded-md bg-stone-200/60 px-3 py-2 text-xs dark:bg-stone-800/60">
            <summary className="cursor-pointer font-medium">Executor access after this phase</summary>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              <ReachabilityList label="Inherited usage" values={phase.executor_usage} />
              <ReachabilityList label="SET ROLE" values={phase.executor_reachability} />
            </div>
          </details>
        </li>
      ))}
    </ol>
  )
}

function ReachabilityList({ label, values = [] }) {
  return (
    <div>
      <p className="font-semibold text-muted-foreground">{label}</p>
      {values.length === 0 ? <p className="mt-1">No role paths</p> : (
        <ul className="mt-1 space-y-1">
          {values.map((value, index) => <li key={`${value.role}-${index}`} className="flex justify-between gap-2"><span className="truncate font-mono">{value.role}</span><span className={value.status === 'reachable' ? 'text-teal-700 dark:text-teal-300' : value.status === 'unknown' ? 'text-amber-700 dark:text-amber-300' : 'text-red-700 dark:text-red-300'}>{humanize(value.status)}</span></li>)}
        </ul>
      )}
    </div>
  )
}

function FindingItem({ finding, changes }) {
  const severity = finding.severity ?? 'warning'
  const tones = {
    error: 'border-red-300 bg-red-50 text-red-950 dark:border-red-900 dark:bg-red-950/30 dark:text-red-100',
    info: 'border-teal-300 bg-teal-50 text-teal-950 dark:border-teal-900 dark:bg-teal-950/30 dark:text-teal-100',
    warning: 'border-amber-300 bg-amber-50 text-amber-950 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-100',
  }
  const indices = Array.isArray(finding.change_indices) && finding.change_indices.length > 0
    ? finding.change_indices
    : finding.change_index == null ? [] : [finding.change_index]
  const change = indices.length > 0 ? changes[indices[0]] : null
  const changeText = change ? `${describeChange(change)}${indices.length > 1 ? ` +${indices.length - 1} more` : ''}` : ''
  return (
    <li data-severity={severity} className={`flex min-w-0 gap-3 rounded-lg border p-3 text-sm ${tones[severity] ?? tones.warning}`}>
      <IconAlertTriangle className="mt-0.5 size-4 shrink-0" />
      <span className="min-w-0 break-words">
        <span className="mb-1 block text-xs font-semibold uppercase">{humanize(severity)}</span>
        {(finding.phase || change) && <span className="mb-1 block text-xs font-semibold opacity-75">{finding.phase ? humanize(finding.phase) : 'Plan'}{changeText ? ` · ${changeText}` : ''}</span>}
        {finding.message}
      </span>
    </li>
  )
}

const CONNECTION_PREVIEW_SIZE = 8

function ConnectionGroup({ title, entries, onSelect }) {
  const [expanded, setExpanded] = useState(false)
  const displayed = expanded ? entries : entries.slice(0, CONNECTION_PREVIEW_SIZE)
  return (
    <section className="mt-5">
      <h4 className="text-sm font-semibold">{title} <span className="font-normal text-muted-foreground">{entries.length}</span></h4>
      <ul aria-label={title} className="mt-2 divide-y rounded-md border text-sm">
        {displayed.map(({ node, label, detail }, index) => (
          <li key={index}>
            <button type="button" disabled={!node} onClick={() => onSelect(node)} className="block w-full px-3 py-2 text-left break-words enabled:hover:bg-stone-50 dark:enabled:hover:bg-stone-800">
              <span className="font-mono text-xs font-semibold">{label}</span>
              {detail && <span className="block text-xs text-muted-foreground">{detail}</span>}
            </button>
          </li>
        ))}
      </ul>
      {entries.length > CONNECTION_PREVIEW_SIZE && <button type="button" onClick={() => setExpanded((value) => !value)} className="mt-2 text-xs font-semibold text-amber-700 underline-offset-4 hover:underline dark:text-amber-300">{expanded ? 'Show fewer' : `Show all ${entries.length}`}</button>}
    </section>
  )
}

// Callers key this component by the node that was opened, so opening another
// one starts a new trail.
function RoleSheet({ node: openedNode, visual, onClose }) {
  const [trail, setTrail] = useState([openedNode])
  const [search, setSearch] = useState('')
  const heading = useRef(null)
  const node = trail.at(-1)
  const groups = useMemo(() => groupConnections(visual, node.id), [visual, node.id])
  const connectionCount = groups.reduce((total, group) => total + group.entries.length, 0)
  const query = search.trim().toLowerCase()
  const shownGroups = query
    ? groups.map((group) => ({ ...group, entries: group.entries.filter((entry) => entry.label.toLowerCase().includes(query)) })).filter((group) => group.entries.length > 0)
    : groups

  // The control that moved along the trail is gone afterwards, so focus follows
  // to the heading that names the new node.
  function follow(nextTrail) {
    setTrail(nextTrail)
    setSearch('')
    heading.current?.focus()
    heading.current?.scrollIntoView({ block: 'nearest' })
  }

  return (
    <ModalOverlay isOpen isDismissable onOpenChange={(open) => { if (!open) onClose() }} className="fixed inset-0 z-[70] flex items-end bg-stone-950/35 sm:items-center sm:justify-center">
      <Modal className="max-h-[75vh] w-full overflow-y-auto rounded-t-2xl border bg-white p-5 shadow-2xl outline-none sm:max-w-lg sm:rounded-2xl dark:bg-stone-900">
      <Dialog aria-labelledby="role-sheet-title" className="outline-none">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0"><p className="text-xs font-semibold tracking-wider text-amber-700 uppercase dark:text-amber-300">{humanize(node.kind)}</p><h3 id="role-sheet-title" ref={heading} tabIndex={-1} className="mt-1 break-words text-xl font-semibold outline-none">{node.label}</h3></div>
          <button type="button" onClick={onClose} aria-label="Close role details" className="rounded-md p-2 hover:bg-stone-100 dark:hover:bg-stone-800"><IconX className="size-5" /></button>
        </div>
        {trail.length > 1 && <button type="button" onClick={() => follow(trail.slice(0, -1))} className="mt-2 flex items-center gap-1 text-left text-xs font-semibold break-all text-amber-700 underline-offset-4 hover:underline dark:text-amber-300"><IconArrowLeft className="size-4 shrink-0" /> Back to {trail.at(-2).label}</button>}
        <dl className="mt-5 grid grid-cols-2 gap-3 text-sm">
          <div><dt className="text-muted-foreground">Login</dt><dd>{node.login == null ? 'Not applicable' : node.login ? 'Yes' : 'No'}</dd></div>
          <div><dt className="text-muted-foreground">Connections</dt><dd>{connectionCount}</dd></div>
        </dl>
        {node.id === 'external:PUBLIC' && <p className="mt-3 text-sm">PUBLIC is every role. Whatever is granted here, all roles have.</p>}
        {visual.meta.collapsed && <p className="mt-3 text-xs text-muted-foreground">Grants are grouped by schema and object type, so a listed privilege may cover only some of those objects.</p>}
        {connectionCount > CONNECTION_PREVIEW_SIZE && <label className="mt-4 block text-sm font-medium">Filter connections<input type="search" value={search} onChange={(event) => setSearch(event.target.value)} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm" /></label>}
        {query && shownGroups.length === 0 && <p role="status" className="mt-3 text-sm text-muted-foreground">No matching connections</p>}
        {shownGroups.map((group) => <ConnectionGroup key={`${node.id}:${group.title}`} {...group} onSelect={(next) => follow([...trail, next])} />)}
      </Dialog>
      </Modal>
    </ModalOverlay>
  )
}

const MAX_GRAPH_NODES = 48
const GRAPH_BOX = { width: 140, height: 56 }

/** Nodes are sorted by kind, so a plain slice of a large graph could hold no roles at all. */
function mostConnectedNodes(visual) {
  if (visual.nodes.length <= MAX_GRAPH_NODES) return visual.nodes
  const degrees = new Map()
  for (const edge of visual.edges) {
    for (const id of [edge.source, edge.target]) degrees.set(id, (degrees.get(id) ?? 0) + 1)
  }
  const kept = new Set([...visual.nodes]
    .sort((left, right) => (degrees.get(right.id) ?? 0) - (degrees.get(left.id) ?? 0))
    .slice(0, MAX_GRAPH_NODES))
  return visual.nodes.filter((node) => kept.has(node))
}

/** Where the line from `from` to the centre of `to` meets the box around `to`. */
function boxEdgePoint(from, to) {
  const dx = from.x - to.x
  const dy = from.y - to.y
  const scale = Math.min(1, 1 / Math.max(Math.abs(dx) / (GRAPH_BOX.width / 2), Math.abs(dy) / (GRAPH_BOX.height / 2), Number.EPSILON))
  return { x: to.x + dx * scale, y: to.y + dy * scale }
}

function Graph({ visual, onSelect }) {
  const [zoom, setZoom] = useState(1)
  const nodes = useMemo(() => mostConnectedNodes(visual), [visual])
  const nodeIds = new Set(nodes.map((node) => node.id))
  const columns = Math.min(6, Math.max(1, Math.ceil(Math.sqrt(nodes.length))))
  const rows = Math.ceil(nodes.length / columns)
  const width = Math.min(1080, Math.max(360, columns * 170))
  const height = Math.min(720, Math.max(180, rows * 90))
  const positions = new Map(nodes.map((node, index) => {
    const column = index % columns
    const row = Math.floor(index / columns)
    return [node.id, { x: ((column + 0.5) * width) / columns, y: ((row + 0.5) * height) / rows }]
  }))
  return (
    <div className="rounded-xl border bg-[radial-gradient(circle_at_1px_1px,rgba(120,113,108,.22)_1px,transparent_0)] bg-[size:20px_20px]">
      <div className="flex justify-end gap-1 border-b bg-white/80 p-2 dark:bg-stone-900/80">
        <button type="button" aria-label="Zoom graph out" onClick={() => setZoom((value) => Math.max(.6, value - .2))} className="rounded p-2 hover:bg-stone-100 dark:hover:bg-stone-800"><IconZoomOut className="size-4" /></button>
        <span className="min-w-12 py-2 text-center text-xs text-muted-foreground">{Math.round(zoom * 100)}%</span>
        <button type="button" aria-label="Zoom graph in" onClick={() => setZoom((value) => Math.min(1.8, value + .2))} className="rounded p-2 hover:bg-stone-100 dark:hover:bg-stone-800"><IconZoomIn className="size-4" /></button>
      </div>
      <div className="overflow-auto p-3" style={{ touchAction: 'pan-x pan-y' }}>
        {visual.nodes.length > nodes.length && <p className="mb-2 text-xs text-muted-foreground">Showing the {nodes.length} most connected of {visual.nodes.length} nodes. Use the role list for the complete result.</p>}
        <svg viewBox={`0 0 ${width} ${height}`} width={width * zoom} height={height * zoom} role="img" aria-label="Resulting role and privilege graph" data-node-count={nodes.length}>
          <defs><marker id="explorer-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0,0 L7,3.5 L0,7 z" className="fill-teal-600" /></marker></defs>
          {visual.edges.filter((edge) => nodeIds.has(edge.source) && nodeIds.has(edge.target)).map((edge, index) => {
            const source = positions.get(edge.source); const target = positions.get(edge.target)
            if (!source || !target) return null
            const start = boxEdgePoint(target, source); const end = boxEdgePoint(source, target)
            return <line key={index} x1={start.x} y1={start.y} x2={end.x} y2={end.y} className="stroke-teal-600" strokeWidth="2" markerEnd="url(#explorer-arrow)" />
          })}
          {nodes.map((node) => {
            const point = positions.get(node.id)
            return <g key={node.id} role="button" tabIndex="0" aria-label={`${humanize(node.kind)} ${node.label}`} onClick={() => onSelect(node)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') onSelect(node) }} className="cursor-pointer outline-none">
              <rect x={point.x - GRAPH_BOX.width / 2} y={point.y - GRAPH_BOX.height / 2} width={GRAPH_BOX.width} height={GRAPH_BOX.height} rx="10" className="fill-white stroke-stone-400 hover:stroke-amber-500 dark:fill-stone-900 dark:stroke-stone-600" strokeWidth="2" />
              <text x={point.x} y={point.y - 4} textAnchor="middle" className="fill-stone-500 text-[9px] font-semibold uppercase dark:fill-stone-400">{humanize(node.kind)}</text>
              <text x={point.x} y={point.y + 14} textAnchor="middle" className="fill-stone-900 text-[12px] font-semibold dark:fill-stone-100">{node.label.length > 20 ? `${node.label.slice(0, 18)}…` : node.label}</text>
            </g>
          })}
        </svg>
      </div>
    </div>
  )
}

const ROLE_PAGE_SIZE = 24
const ROLE_CONNECTION_PREVIEW_SIZE = 3

function indexRoles(visual) {
  const labels = new Map(visual.nodes.map((node) => [node.id, node.label]))
  const roles = new Map(visual.nodes
    .filter((node) => node.kind === 'role' || node.kind === 'external_principal')
    .map((node) => [node.id, { node, searchLabel: node.label.toLowerCase(), connectionCount: 0, neighbors: [] }]))

  function addConnection(roleId, neighborId, fallbackLabel) {
    const role = roles.get(roleId)
    if (!role) return
    role.connectionCount += 1
    if (role.neighbors.length < ROLE_CONNECTION_PREVIEW_SIZE) {
      role.neighbors.push(labels.get(neighborId) ?? fallbackLabel)
    }
  }

  for (const edge of visual.edges) {
    addConnection(edge.source, edge.target, edge.label)
    if (edge.source !== edge.target) addConnection(edge.target, edge.source, edge.label)
  }
  return [...roles.values()]
}

function RoleAdjacency({ visual, onSelect }) {
  const roles = useMemo(() => indexRoles(visual), [visual])
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  const externalCount = roles.filter(({ node }) => node.kind === 'external_principal').length
  const searchable = roles.length > ROLE_PAGE_SIZE
  const query = searchable ? search.trim().toLowerCase() : ''
  const matches = query ? roles.filter((role) => role.searchLabel.includes(query)) : roles
  const pageCount = Math.ceil(matches.length / ROLE_PAGE_SIZE)
  const currentPage = Math.min(page, Math.max(0, pageCount - 1))
  const start = currentPage * ROLE_PAGE_SIZE
  const displayedRoles = matches.slice(start, start + ROLE_PAGE_SIZE)

  return (
    <section>
      <h2 className="font-display text-xl font-semibold">Role index</h2>
      <p className="mt-1 text-sm text-muted-foreground">Select a role to inspect its connections.{externalCount > 0 && ` This index includes ${externalCount} external principals.`}</p>
      {searchable && (
        <>
          <label className="mt-3 block text-sm font-medium">
            Search roles
            <input type="search" value={search} onChange={(event) => {
              setSearch(event.target.value)
              setPage(0)
            }} className="mt-1 block w-full max-w-md rounded-md border bg-transparent px-3 py-2 text-sm" />
          </label>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs">
            <p role="status" className="text-muted-foreground">
              {matches.length === 0 ? 'No matching roles' : `Showing ${start + 1}–${start + displayedRoles.length} of ${matches.length} ${query ? 'matching roles' : 'roles'}`}
            </p>
            {pageCount > 1 && <PageButtons label="roles" page={currentPage} pageCount={pageCount} onChange={setPage} />}
          </div>
        </>
      )}
      {displayedRoles.length > 0 && (
        <ul key={`${query}:${currentPage}`} className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {displayedRoles.map(({ node, connectionCount, neighbors }) => {
            const remaining = connectionCount - neighbors.length
            return (
              <li key={node.id} className="min-w-0">
                <button type="button" onClick={() => onSelect(node)} className="h-full w-full break-words rounded-lg border bg-white p-3 text-left dark:bg-stone-900">
                  <span className="font-mono text-sm font-semibold">{node.label}</span>
                  {node.login && <>{' '}<span className="ml-2 text-xs text-muted-foreground">login</span></>}
                  <span className="mt-1 block text-xs text-muted-foreground">
                    {connectionCount === 0 ? 'No connections' : neighbors.join(' · ')}{remaining > 0 ? ` · +${remaining} more` : ''}
                  </span>
                </button>
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}

function readableTime(timestamp) {
  const time = new Date(timestamp)
  if (Number.isNaN(time.getTime())) return timestamp
  return `${time.toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' })} UTC`
}

function RecordedReview({ artifact, onSelectNode }) {
  const { provenance, context, preflight, recorded, exploration } = artifact
  const { meta } = recorded.visual
  const noChanges = recorded.changes.length === 0
  const graph = (
    <div>
      <h3 className="font-display text-lg font-semibold">{meta.source === 'desired' ? 'Desired policy' : 'Recorded resulting graph'}</h3>
      <p className="mt-1 text-sm text-muted-foreground">
        {meta.role_count} roles · {meta.membership_count} memberships · {meta.grant_count} grants · {meta.default_privilege_count} default privileges
      </p>
      {meta.collapsed && <p className="mt-1 text-xs text-muted-foreground">This export groups relationships. Some individual grants may be absent from the graph.</p>}
      <div className="mt-3"><RoleAdjacency visual={recorded.visual} onSelect={onSelectNode} /></div>
    </div>
  )
  const changes = useMemo(() => recorded.changes.map((entry) => entry.change), [recorded.changes])
  const phaseStates = useMemo(() => foldRecordedPhaseReachability(recorded.phases), [recorded.phases])
  return (
    <section aria-label="Recorded plan review" className="min-w-0 space-y-6 overflow-hidden rounded-2xl border-2 border-teal-600/40 bg-teal-50/30 p-5 dark:bg-teal-950/10">
      <div><p className="text-xs font-semibold tracking-wider text-teal-700 uppercase dark:text-teal-300">Recorded review</p><h2 className="mt-1 break-all font-display text-xl font-semibold">{provenance.target_label}</h2><p className="mt-2 break-words text-sm text-muted-foreground">Captured <time dateTime={provenance.captured_at}>{readableTime(provenance.captured_at)}</time> by pgroles {provenance.tool_version} against PostgreSQL {provenance.pg_major_version}. This is the exported plan as recorded; opening it does not inspect a database or recompute the plan.</p></div>
      {noChanges && <p className="rounded-lg border border-teal-600/30 p-3 text-sm font-medium">No changes planned in {humanize(context.mode)} mode at capture time.</p>}
      {noChanges ? graph : <ChangeSummary changes={recorded.changes} />}
      <dl className="grid min-w-0 grid-cols-1 gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4"><div className="min-w-0"><dt className="text-muted-foreground">Mode</dt><dd className="font-semibold">{humanize(context.mode)}</dd></div><div className="min-w-0"><dt className="text-muted-foreground">Inspector</dt><dd className="break-all font-mono">{context.inspector.role}{context.inspector.superuser != null ? ` · superuser ${context.inspector.superuser ? 'yes' : 'no'}` : ''}</dd></div><div className="min-w-0"><dt className="text-muted-foreground">Intended executor</dt><dd className="break-all font-mono">{context.intended_executor.role}{context.intended_executor.superuser != null ? ` · superuser ${context.intended_executor.superuser ? 'yes' : 'no'}` : ''}</dd></div><div className="min-w-0"><dt className="text-muted-foreground">Policy digest</dt><dd className="truncate font-mono" title={provenance.policy.content_digest}>{provenance.policy.content_digest}</dd>{provenance.policy.commit && <dd className="truncate font-mono text-xs text-muted-foreground">Commit {provenance.policy.commit}</dd>}</div></dl>
      {context.managed_scope && <details className="rounded-lg border bg-white/70 p-3 text-sm dark:bg-stone-900/70"><summary className="cursor-pointer font-semibold">Managed scope</summary><pre className="mt-3 max-h-64 overflow-auto text-xs">{JSON.stringify(context.managed_scope, null, 2)}</pre></details>}
      <div><h3 className="font-display text-lg font-semibold">Preflight evidence</h3><p className="mt-1 text-xs text-muted-foreground">Authority graph: {context.authority_graph_complete ? 'complete snapshot' : 'partial snapshot; absence is not proof of unavailable authority'}.</p><ul className="mt-2 grid gap-2 sm:grid-cols-3">{preflight.map((item, evidenceIndex) => <li key={`${item.check}-${item.actor_role ?? 'no-actor'}-${evidenceIndex}`} className="rounded-lg border bg-white p-3 text-sm dark:bg-stone-900"><span className="block text-xs text-muted-foreground">{humanize(item.check)}{item.actor_role ? ` · ${item.actor_role}` : ''}</span><strong className={item.status === 'failed' ? 'text-red-700 dark:text-red-300' : ''}>{humanize(item.status)}</strong>{item.issue_count > 0 && <span> · {item.issue_count} issue{item.issue_count === 1 ? '' : 's'}</span>}<p className="mt-1 text-xs text-muted-foreground">{humanize(item.coverage.kind)} coverage · {item.coverage.checked_change_indices.length} checked · {item.coverage.unchecked_change_indices.length} unchecked</p>{item.coverage.checks_performed.length > 0 && <p className="mt-1 text-xs text-muted-foreground">Checks: {item.coverage.checks_performed.map(humanize).join(', ')}</p>}{item.issues?.length > 0 && <ul className="mt-2 space-y-1 text-xs">{item.issues.map((issue, index) => <li key={`${issue.code}-${index}`}><strong>{humanize(issue.code)}</strong>{issue.role ? ` · ${issue.role}` : ''}: {issue.message}</li>)}</ul>}</li>)}</ul></div>
      {!noChanges && <RecordedChanges changes={recorded.changes} />}
      {recorded.findings.length > 0 && <div><h3 className="font-display text-lg font-semibold">Recorded findings</h3><ul className="mt-2 space-y-2">{recorded.findings.map((finding, index) => <FindingItem key={index} finding={finding} changes={changes} />)}</ul></div>}
      {recorded.phases.length > 0 && <div><h3 className="font-display text-lg font-semibold">Recorded phases</h3><p className="mt-1 text-xs leading-5 text-muted-foreground">Reachability is the recorded conservative model for {context.intended_executor.role}, not a live preflight. Missing executor membership facts may produce unknown or unreachable results.</p><ol className="mt-2 space-y-3">{recorded.phases.map((phase, phaseIndex) => <li key={`${phase.phase}-${phaseIndex}`} className="rounded-lg border bg-white p-3 dark:bg-stone-900"><strong>{humanize(phase.phase)}</strong><PhaseChanges changes={phase.change_indices.map((index) => changes[index])} /><div className="mt-3 grid gap-2 sm:grid-cols-2"><ReachabilityList label="Inherited usage" values={phaseStates[phaseIndex].executor_usage}/><ReachabilityList label="SET ROLE" values={phaseStates[phaseIndex].executor_reachability}/></div></li>)}</ol></div>}
      {(recorded.sql_preview.status !== 'available' || !!recorded.sql_preview.sql) && <div className="min-w-0"><h3 className="font-display text-lg font-semibold">SQL preview</h3>{recorded.sql_preview.status === 'available' ? <pre className="mt-2 max-h-96 w-full max-w-full overflow-auto rounded-lg bg-stone-950 p-4 text-xs leading-5 text-stone-100">{recorded.sql_preview.sql}</pre> : <p className="mt-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-950 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-100">SQL omitted: {humanize(recorded.sql_preview.reason)}. Sensitive changes: {recorded.sql_preview.sensitive_change_indices.join(', ') || 'not listed'}.</p>}</div>}
      {!noChanges && graph}
      {recorded.omissions?.map((omission, omissionIndex) => <p key={`${omission.field}-${omissionIndex}`} className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-100">{humanize(omission.field)} omitted: {humanize(omission.reason)}</p>)}
      <div className="rounded-lg bg-stone-200/60 p-3 text-xs leading-5 text-muted-foreground dark:bg-stone-800/60"><p>Review fingerprint: <code className="break-all">{recorded.review_fingerprint}</code>. This is a portable content fingerprint, not an approval token.</p><p className="mt-1">Provenance and fingerprint are displayed as recorded; this viewer does not authenticate the artifact.</p><p className="mt-1">Hypothetical variation unavailable{exploration.reason === 'recorded_only_export' ? '. This file contains a recorded plan. To try changes, return to the policy explorer and use a current-state snapshot.' : `: ${humanize(exploration.reason)}.`}</p></div>
    </section>
  )
}

export function PgrolesExplorer() {
  const router = useRouter()
  const fileInput = useRef(null)
  const reviewFileInput = useRef(null)
  const analysisRun = useRef(0)
  const loadedScenario = useRef(null)
  const initial = DEFAULT_SCENARIO
  const initialExecutor = initial.request.executor
  const [activeScenarioId, setActiveScenarioId] = useState(initial.id)
  const [activeCaseId, setActiveCaseId] = useState('')
  const [scenarioNotice, setScenarioNotice] = useState('')
  const [desiredYaml, setDesiredYaml] = useState(initial.request.desired_yaml)
  const [snapshot, setSnapshot] = useState(initial.request.current)
  const [snapshotName, setSnapshotName] = useState(initial.title)
  const [executorRole, setExecutorRole] = useState(initialExecutor.role)
  const [executorSuperuser, setExecutorSuperuser] = useState(initialExecutor.superuser)
  const [executorCreaterole, setExecutorCreaterole] = useState(initialExecutor.createrole ?? 'unknown')
  const [executorMemberships, setExecutorMemberships] = useState(initialExecutor.memberships)
  const [newMembershipSetRole, setNewMembershipSetRole] = useState(initialExecutor.new_membership_set_role)
  const [newRoleSetRole, setNewRoleSetRole] = useState(initialExecutor.new_role_set_role)
  const [newRoleInherit, setNewRoleInherit] = useState(initialExecutor.new_role_inherit)
  const [newRoleAdminOption, setNewRoleAdminOption] = useState(initialExecutor.new_role_admin_option)
  const [mode, setMode] = useState(initial.request.mode)
  const [pgMajorVersion, setPgMajorVersion] = useState(initial.request.pg_major_version ?? DEFAULT_PG_MAJOR_VERSION)
  const [pgVersionFromSnapshot, setPgVersionFromSnapshot] = useState(false)
  const [authorityGraphComplete, setAuthorityGraphComplete] = useState(initial.request.authority_graph_complete ?? true)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(false)
  const [showGraph, setShowGraph] = useState(false)
  const [selectedNode, setSelectedNode] = useState(null)
  const [reviewArtifact, setReviewArtifact] = useState(null)

  const snapshotRoles = snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot.roles) && snapshot.roles && typeof snapshot.roles === 'object' ? snapshot.roles : null
  const executorInSnapshot = snapshotRoles !== null && Object.prototype.hasOwnProperty.call(snapshotRoles, executorRole)
  const snapshotExecutorSuperuser = executorInSnapshot && snapshotRoles[executorRole]?.superuser === true
  // Mirrors the analyzer: a snapshot SUPERUSER cannot be asserted away, while an
  // explicit superuser fact wins over a snapshot entry without the flag.
  const effectiveExecutorSuperuser = snapshotExecutorSuperuser || executorSuperuser
  const executorSuperuserOverridesSnapshot = executorInSnapshot && !snapshotExecutorSuperuser && executorSuperuser
  const findingsBySeverity = useMemo(() => result?.findings ?? [], [result])
  const errorCount = useMemo(() => findingsBySeverity.filter((finding) => finding.severity === 'error').length, [findingsBySeverity])
  const activeScenario = getExplorerScenario(activeScenarioId) ?? initial
  const scenarioVariants = variantCases(activeScenario)
  const pgVersionChoices = PG_MAJOR_VERSION_CHOICES.includes(pgMajorVersion) ? PG_MAJOR_VERSION_CHOICES : [...PG_MAJOR_VERSION_CHOICES, pgMajorVersion].sort((left, right) => left - right)

  function clearAnalysis() {
    analysisRun.current += 1
    setResult(null)
    setSelectedNode(null)
    setLoading(false)
  }

  // A superuser assertion made for another role does not carry over to a role
  // the snapshot describes; the box can be ticked again to override the snapshot.
  function editExecutorRole(role) {
    setExecutorRole(role)
    if (snapshotRoles !== null && Object.prototype.hasOwnProperty.call(snapshotRoles, role)) setExecutorSuperuser(false)
    setActiveCaseId('custom')
    clearAnalysis()
  }

  function applyExecutor(executor = {}) {
    setExecutorRole(executor.role ?? '')
    setExecutorSuperuser(Boolean(executor.superuser))
    setExecutorCreaterole(executor.createrole ?? 'unknown')
    setExecutorMemberships(executor.memberships ?? [])
    setNewMembershipSetRole(executor.new_membership_set_role ?? 'unknown')
    setNewRoleSetRole(executor.new_role_set_role ?? 'unknown')
    setNewRoleInherit(executor.new_role_inherit ?? 'unknown')
    setNewRoleAdminOption(executor.new_role_admin_option ?? 'unknown')
  }

  useEffect(() => {
    if (!router.isReady) return
    const queryValue = Array.isArray(router.query.scenario) ? router.query.scenario[0] : router.query.scenario
    const queryKey = queryValue ?? DEFAULT_SCENARIO.id
    if (loadedScenario.current === queryKey) return
    loadedScenario.current = queryKey
    const scenario = getExplorerScenario(queryValue) ?? DEFAULT_SCENARIO
    setScenarioNotice(queryValue && !getExplorerScenario(queryValue) ? `Unknown scenario “${queryValue}”. Showing ${DEFAULT_SCENARIO.title}.` : '')
    setActiveScenarioId(scenario.id)
    setActiveCaseId('')
    setDesiredYaml(scenario.request.desired_yaml)
    setSnapshot(scenario.request.current)
    setSnapshotName(scenario.title)
    applyExecutor(scenario.request.executor)
    setMode(scenario.request.mode)
    setPgMajorVersion(scenario.request.pg_major_version ?? DEFAULT_PG_MAJOR_VERSION)
    setPgVersionFromSnapshot(false)
    setAuthorityGraphComplete(scenario.request.authority_graph_complete ?? true)
    analysisRun.current += 1
    setResult(null)
    setSelectedNode(null)
    setLoading(false)
    setError(null)
  }, [router.isReady, router.query.scenario])

  function selectScenario(id) {
    router.push({ pathname: router.pathname, query: { scenario: id } }, undefined, { shallow: true })
  }

  function selectScenarioCase(caseId) {
    setActiveCaseId(caseId)
    const scenarioCase = activeScenario.cases?.find((candidate) => candidate.id === caseId)
    const overrides = scenarioCase?.requestOverrides ?? {}
    const request = activeScenario.request
    setMode(overrides.mode ?? request.mode)
    applyExecutor(overrides.executor ?? request.executor)
    setPgMajorVersion(overrides.pg_major_version ?? request.pg_major_version ?? DEFAULT_PG_MAJOR_VERSION)
    setPgVersionFromSnapshot(false)
    setAuthorityGraphComplete(overrides.authority_graph_complete ?? request.authority_graph_complete ?? true)
    clearAnalysis()
    setError(null)
  }

  async function importSnapshot(event) {
    const file = event.target.files?.[0]
    if (!file) return
    clearAnalysis()
    const run = analysisRun.current
    setError(null)
    try {
      validateSnapshotFileSize(file.size)
      const input = JSON.parse(await file.text())
      if (analysisRun.current !== run) return
      if (typeof input?.schema_version === 'string' && input.schema_version.startsWith('pgroles.review-artifact.')) {
        validateReviewArtifactFileSize(file.size)
        setReviewArtifact(reviewArtifactImport(input))
        return
      }
      const parsed = explorerImport(input)
      if (analysisRun.current !== run) return
      setSnapshot(parsed.current)
      setSnapshotName(file.name)
      setActiveCaseId('custom')
      applyExecutor({ ...parsed.executor, role: parsed.executor?.role || executorRole })
      if (parsed.pgMajorVersion != null) setPgMajorVersion(parsed.pgMajorVersion)
      setPgVersionFromSnapshot(parsed.pgMajorVersion != null)
      setAuthorityGraphComplete(parsed.authorityGraphComplete ?? true)
    } catch (readError) {
      if (analysisRun.current === run) {
        setError({ kind: 'import', message: `Could not read snapshot: ${readableWasmError(readError)}` })
      }
    } finally {
      event.target.value = ''
    }
  }

  async function importReview(event) {
    const file = event.target.files?.[0]
    if (!file) return
    clearAnalysis()
    setReviewArtifact(null)
    const run = analysisRun.current
    setError(null)
    try {
      validateReviewArtifactFileSize(file.size)
      const artifact = reviewArtifactImport(JSON.parse(await file.text()))
      if (analysisRun.current === run) setReviewArtifact(artifact)
    } catch (readError) {
      if (analysisRun.current === run) setError({ kind: 'import', message: `Could not read review artifact: ${readableWasmError(readError)}` })
    } finally {
      event.target.value = ''
    }
  }

  async function runAnalysis() {
    const run = ++analysisRun.current
    setLoading(true)
    setError(null)
    let analyze
    try {
      analyze = await loadAnalyzer(router.basePath)
    } catch (loadError) {
      if (analysisRun.current === run) {
        setResult(null)
        setError({ kind: 'load', message: `Could not load the WASM analyzer: ${readableWasmError(loadError)}. Check your connection and try again.` })
        setLoading(false)
      }
      return
    }
    if (analysisRun.current !== run) return
    try {
      const request = analyzeRequest({
        current: snapshot, desiredYaml, mode, pgMajorVersion, authorityGraphComplete,
        executorRole, executorSuperuser: effectiveExecutorSuperuser, executorCreaterole, executorMemberships,
        newMembershipSetRole, newRoleSetRole, newRoleInherit, newRoleAdminOption,
      })
      setResult(analyze(request))
    } catch (analysisError) {
      setResult(null)
      setError({ kind: 'analysis', message: readableWasmError(analysisError) })
    } finally {
      setLoading(false)
    }
  }

  const errorAlert = error && (
    <div role="alert" data-error-kind={error.kind} className="flex gap-3 rounded-xl border border-red-300 bg-red-50 p-4 text-sm text-red-900 dark:border-red-900 dark:bg-red-950/30 dark:text-red-100">
      <IconAlertTriangle className="mt-0.5 size-5 shrink-0" />
      <div className="min-w-0"><strong>{ERROR_TITLES[error.kind]}</strong><p className="mt-1 whitespace-pre-wrap break-words">{error.message}</p></div>
    </div>
  )

  if (reviewArtifact) {
    return (
      <div className="not-prose space-y-7">
        <div className="rounded-2xl border bg-white p-4 text-sm text-muted-foreground dark:bg-stone-900">The recorded artifact is read locally and is not uploaded, persisted, added to URLs, or included in telemetry.</div>
        <div className="flex flex-wrap gap-3">
          <input ref={reviewFileInput} aria-label="Recorded review file" type="file" accept="application/json,.json" onChange={importReview} className="sr-only" />
          <button type="button" onClick={() => reviewFileInput.current?.click()} className="rounded-lg border px-4 py-2 text-sm font-semibold">Open another recorded review</button>
          <button type="button" onClick={() => { setReviewArtifact(null); setSelectedNode(null) }} className="rounded-lg border px-4 py-2 text-sm font-semibold">Return to policy explorer</button>
        </div>
        <RecordedReview artifact={reviewArtifact} onSelectNode={setSelectedNode} />
        {selectedNode && <RoleSheet key={selectedNode.id} node={selectedNode} visual={reviewArtifact.recorded.visual} onClose={() => setSelectedNode(null)} />}
      </div>
    )
  }

  return (
    <div className="not-prose space-y-7">
      <div className="rounded-2xl border bg-white p-4 text-sm text-muted-foreground dark:bg-stone-900">
        Analysis runs in this browser. Snapshot and policy data are not uploaded, persisted, added to URLs, or included in telemetry.
      </div>

      <section className="rounded-2xl border bg-white p-5 dark:bg-stone-900">
        <h2 className="font-display text-base font-semibold">Recorded plan review</h2>
        <p className="mt-1 text-sm text-muted-foreground">Open a JSON file from <code>pgroles diff --review-out</code> (v2 or v3). Browse the recorded plan and roles without connecting to the database.</p>
        <input ref={reviewFileInput} aria-label="Recorded review file" type="file" accept="application/json,.json" onChange={importReview} className="sr-only" />
        <button type="button" onClick={() => reviewFileInput.current?.click()} className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg border px-4 py-2.5 text-sm font-semibold hover:bg-stone-50 sm:w-auto dark:hover:bg-stone-800"><IconFileUpload className="size-4" /> Open recorded review</button>
      </section>

      {scenarioNotice && <div role="status" className="rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-100">{scenarioNotice}</div>}

      <section className="rounded-2xl border bg-white p-5 dark:bg-stone-900">
        <p className="text-xs font-semibold tracking-wider text-amber-700 uppercase dark:text-amber-300">Acme scenario</p>
        <h2 className="mt-1 font-display text-xl font-semibold">{activeScenario.title}</h2>
        <p className="mt-2 text-sm text-muted-foreground">{activeScenario.description}</p>
        <p className="mt-3 text-sm leading-6">{activeScenario.explanation}</p>
        <div className="mt-4 flex flex-wrap gap-x-4 gap-y-2 text-sm font-semibold">
          {activeScenario.relatedDocs.map((related) => <Link key={related.href} href={related.href} className="text-amber-700 underline-offset-4 hover:underline dark:text-amber-300">{related.label} <span aria-hidden="true">→</span></Link>)}
        </div>
      </section>

      <section className="grid gap-5 xl:grid-cols-[minmax(0,1.2fr)_minmax(18rem,.8fr)]">
        <div className="overflow-hidden rounded-2xl border bg-white dark:bg-stone-900">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3">
            <div><h2 className="font-display text-base font-semibold">Desired YAML</h2><p className="text-xs text-muted-foreground">Validate, inspect expansion, then compare with the snapshot.</p></div>
            <select aria-label="Load bundled scenario" value={activeScenarioId} onChange={(event) => selectScenario(event.target.value)} className="max-w-full rounded-md border bg-transparent px-3 py-2 text-sm">{explorerScenarios.map((scenario) => <option key={scenario.id} value={scenario.id}>{scenario.title}</option>)}</select>
          </div>
          <textarea aria-label="Desired YAML" spellCheck="false" value={desiredYaml} onChange={(event) => { setDesiredYaml(event.target.value); clearAnalysis() }} className="min-h-[28rem] w-full resize-y bg-stone-950 p-4 font-mono text-[13px] leading-6 text-stone-100 outline-none" />
          <PolicyAuthoring key={desiredYaml} desiredYaml={desiredYaml} basePath={router.basePath} />
        </div>

        <div className="space-y-5">
          <section className="rounded-2xl border bg-white p-5 dark:bg-stone-900">
            <h2 className="font-display text-base font-semibold">Current snapshot</h2>
            <p className="mt-1 break-all text-sm text-muted-foreground">{snapshotName}</p>
            <p className="mt-1 text-xs text-muted-foreground">Authority graph: {authorityGraphComplete ? 'complete; a missing path proves no authority' : 'partial; missing paths are unknown'}</p>
            <input ref={fileInput} aria-label="Sanitized snapshot file" type="file" accept="application/json,.json" onChange={importSnapshot} className="sr-only" />
            <button type="button" onClick={() => fileInput.current?.click()} className="mt-4 flex w-full items-center justify-center gap-2 rounded-lg border px-4 py-2.5 text-sm font-semibold hover:bg-stone-50 dark:hover:bg-stone-800"><IconFileUpload className="size-4" /> Import sanitized JSON</button>
            <p className="mt-2 text-xs leading-5 text-muted-foreground">For comparing YAML, use a hand-authored pgroles.explorer.v1 snapshot. CLI reviews open in read-only mode. <Link href="/docs/explorer-snapshots" className="font-semibold text-amber-700 underline-offset-4 hover:underline dark:text-amber-300">Snapshot format and scrubbing</Link></p>
          </section>
          <section className="space-y-4 rounded-2xl border bg-white p-5 dark:bg-stone-900">
            {scenarioVariants.length > 0 && (
              <div>
                <label className="block text-sm font-medium">
                  Scenario variant
                  <select aria-label="Scenario variant" value={activeCaseId} onChange={(event) => selectScenarioCase(event.target.value)} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm">
                    <option value="">Scenario default</option>
                    <option value="custom" disabled>Custom / imported facts</option>
                    {scenarioVariants.map((scenarioCase) => <option key={scenarioCase.id} value={scenarioCase.id}>{scenarioCase.title ?? humanize(scenarioCase.id)}</option>)}
                  </select>
                </label>
                {activeCaseId && activeCaseId !== 'custom' && <p className="mt-2 text-xs leading-5 text-muted-foreground">{activeScenario.cases.find((scenarioCase) => scenarioCase.id === activeCaseId)?.description}</p>}
              </div>
            )}
            <label className="block text-sm font-medium">Executor role<input value={executorRole} onChange={(event) => editExecutorRole(event.target.value)} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 font-mono text-sm" /></label>
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={effectiveExecutorSuperuser} disabled={snapshotExecutorSuperuser} onChange={(event) => { setExecutorSuperuser(event.target.checked); setActiveCaseId('custom'); clearAnalysis() }} /> Executor is a superuser {snapshotExecutorSuperuser && <span className="text-xs text-muted-foreground">From snapshot</span>}{executorSuperuserOverridesSnapshot && <span className="text-xs text-muted-foreground">Overrides snapshot</span>}</label>
            <label className="block text-sm font-medium">Executor CREATEROLE<select aria-label="Executor CREATEROLE" value={executorCreaterole} onChange={(event) => { setExecutorCreaterole(event.target.value); setActiveCaseId('custom'); clearAnalysis() }} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm"><option value="unknown">Unknown (use the snapshot role)</option><option value="allowed">Allowed</option><option value="denied">Denied</option></select><span className="mt-1 block text-xs font-normal text-muted-foreground">Consulted for membership grants on PostgreSQL 15 and earlier.</span></label>
            <label className="block text-sm font-medium">New membership SET ROLE<select value={newMembershipSetRole} onChange={(event) => { setNewMembershipSetRole(event.target.value); setActiveCaseId('custom'); clearAnalysis() }} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm"><option value="allowed">Allowed (PostgreSQL 16+ default)</option><option value="denied">Denied</option><option value="unknown">Unknown</option></select></label>
            <label className="block text-sm font-medium">PostgreSQL version<select aria-label="PostgreSQL major version" value={pgMajorVersion} onChange={(event) => { setPgMajorVersion(Number(event.target.value)); setPgVersionFromSnapshot(false); setActiveCaseId('custom'); clearAnalysis() }} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm">{pgVersionChoices.map((version) => <option key={version} value={version}>PostgreSQL {version}{version === DEFAULT_PG_MAJOR_VERSION ? ' (default)' : ''}</option>)}</select>{pgVersionFromSnapshot && <span className="mt-1 block text-xs font-normal text-muted-foreground">From snapshot</span>}</label>
            <label className="block text-sm font-medium">Reconciliation mode<select value={mode} onChange={(event) => { setMode(event.target.value); clearAnalysis() }} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm"><option value="authoritative">Authoritative</option><option value="additive">Additive</option><option value="adopt">Adopt</option></select></label>
            <button type="button" onClick={runAnalysis} disabled={loading || !executorRole.trim()} className="flex w-full items-center justify-center gap-2 rounded-lg bg-amber-500 px-4 py-3 font-semibold text-stone-950 hover:bg-amber-400 disabled:cursor-not-allowed disabled:opacity-50">
              {loading ? <IconLoader2 className="size-5 animate-spin" /> : <IconPlayerPlay className="size-5" />} {loading ? 'Loading analyzer…' : 'Analyze plan'}
            </button>
            <p className="text-xs leading-5 text-muted-foreground">The WASM module is downloaded when you first validate, inspect expansion, or analyze a plan.</p>
          </section>
        </div>
      </section>

      {errorAlert}

      {result && <section aria-live="polite" aria-label="Analysis results" className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <div className="rounded-xl border bg-white p-4 dark:bg-stone-900"><span className="text-xs text-muted-foreground">Changes</span><strong className="mt-1 block text-2xl">{result.changes.length}</strong></div>
          <div className="rounded-xl border bg-white p-4 dark:bg-stone-900"><span className="text-xs text-muted-foreground">Findings</span><strong className="mt-1 block text-2xl">{result.findings.length}</strong>{errorCount > 0 && <span className="mt-1 block text-xs font-semibold text-red-700 dark:text-red-300">{errorCount} error{errorCount === 1 ? '' : 's'}</span>}</div>
          <div data-testid="analysis-target" className="rounded-xl border bg-white p-4 dark:bg-stone-900"><span className="text-xs text-muted-foreground">Analyzed for</span><strong className="mt-1 block text-2xl">{result.pg_major_version != null ? `PostgreSQL ${result.pg_major_version}` : 'PostgreSQL version not reported'}</strong>{result.authority_graph_complete != null && <span className="mt-1 block text-xs text-muted-foreground">{result.authority_graph_complete ? 'Complete authority graph' : 'Partial authority graph'}</span>}</div>
          <div className="min-w-0 rounded-xl border bg-white p-4 dark:bg-stone-900"><span className="text-xs text-muted-foreground">Illustrative plan fingerprint</span><code className="mt-1 block truncate text-sm" title={result.plan_fingerprint}>{result.plan_fingerprint}</code></div>
        </div>
        <p className="rounded-lg bg-stone-200/60 px-4 py-3 text-xs leading-5 text-muted-foreground dark:bg-stone-800/60">This fingerprint identifies the effects, mode, and executor facts supplied to this browser analysis. It is not an approval token and does not include verified target identity or the full execution context.</p>

        {findingsBySeverity.length > 0 && <div><h2 className="font-display text-xl font-semibold">Authority findings</h2><ul className="mt-3 space-y-2">{findingsBySeverity.map((finding, index) => <FindingItem key={index} finding={finding} changes={result.changes} />)}</ul></div>}

        <div><h2 className="font-display text-xl font-semibold">Execution phases</h2><p className="mt-1 mb-5 text-sm text-muted-foreground">Each boundary is simulated by pgroles-core before the next phase is evaluated.</p><PhaseTimeline phases={result.phases} focusPhase={activeScenario.focusPhase} /></div>

        <RoleAdjacency visual={result.visual} onSelect={setSelectedNode} />
        <div>
          <button type="button" onClick={() => setShowGraph((visible) => !visible)} aria-expanded={showGraph} className="flex w-full items-center justify-between rounded-xl border bg-white p-4 text-left font-semibold dark:bg-stone-900"><span className="flex items-center gap-2"><IconNetwork className="size-5"/> Resulting role graph</span><IconChevronRight className={`size-5 transition ${showGraph ? 'rotate-90' : ''}`}/></button>
          {showGraph && <div className="mt-3"><p className="mb-2 text-xs text-muted-foreground">Scroll to explore. Select a node for role and connection details.</p><Graph visual={result.visual} onSelect={setSelectedNode}/></div>}
        </div>
      </section>}
      {selectedNode && result && <RoleSheet key={selectedNode.id} node={selectedNode} visual={result.visual} onClose={() => setSelectedNode(null)} />}
    </div>
  )
}
