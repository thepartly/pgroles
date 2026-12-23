import { useMemo, useState } from 'react'

import { PageButtons } from '@/components/PageButtons'
import { changeLabel, describeChange, recordedChangeDetail } from '@/lib/pgrolesExplorer.mjs'

const CHANGE_PAGE_SIZE = 25
const PHASE_OPEN_LIMIT = 10
const PHASE_LINE_LIMIT = 200

function countBy(values) {
  const counts = new Map()
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1)
  return [...counts]
}

export function ChangeSummary({ changes }) {
  const kinds = countBy(changes.map((entry) => changeLabel(entry.change).title))
  const high = changes.filter((entry) => entry.priority === 'High').length
  return (
    <p className="rounded-lg border border-teal-600/30 p-3 text-sm">
      <strong>{changes.length} change{changes.length === 1 ? '' : 's'} planned.</strong>{' '}
      {kinds.map(([title, count]) => `${title}: ${count}`).join(' · ')}
      {high > 0 && <strong className="block text-red-700 dark:text-red-300">{high} high priority</strong>}
    </p>
  )
}

export function RecordedChanges({ changes }) {
  const rows = useMemo(() => changes.map((entry) => {
    const label = changeLabel(entry.change)
    const detail = recordedChangeDetail(entry.change)
    return { entry, ...label, detail, searchText: `${label.title} ${label.subject} ${detail}`.toLowerCase() }
  }), [changes])
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('')
  const [priority, setPriority] = useState('')
  const [page, setPage] = useState(0)
  const searchable = rows.length > CHANGE_PAGE_SIZE
  const words = search.toLowerCase().split(/\s+/).filter(Boolean)
  const matches = rows.filter((row) => (!kind || row.title === kind) && (!priority || row.entry.priority === priority) && words.every((word) => row.searchText.includes(word)))
  const filtered = matches.length !== rows.length
  const pageCount = Math.ceil(matches.length / CHANGE_PAGE_SIZE)
  const start = page * CHANGE_PAGE_SIZE
  const displayed = matches.slice(start, start + CHANGE_PAGE_SIZE)

  function filterWith(setter) {
    return (event) => {
      setter(event.target.value)
      setPage(0)
    }
  }

  return (
    <div className="min-w-0">
      <h3 className="font-display text-lg font-semibold">Recorded changes</h3>
      {searchable && (
        <>
          <div className="mt-2 grid gap-3 text-sm font-medium sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)]">
            <label>Search changes<input type="search" value={search} onChange={filterWith(setSearch)} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm" /></label>
            <label>Kind<select aria-label="Change kind" value={kind} onChange={filterWith(setKind)} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm"><option value="">All kinds</option>{countBy(rows.map((row) => row.title)).map(([title, count]) => <option key={title} value={title}>{title} ({count})</option>)}</select></label>
            <label>Priority<select aria-label="Change priority" value={priority} onChange={filterWith(setPriority)} className="mt-1 block w-full rounded-md border bg-transparent px-3 py-2 text-sm"><option value="">All priorities</option>{countBy(changes.map((entry) => entry.priority)).map(([name, count]) => <option key={name} value={name}>{name} ({count})</option>)}</select></label>
          </div>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs">
            <p role="status" className="text-muted-foreground">{matches.length === 0 ? 'No matching changes' : `Showing ${start + 1}–${start + displayed.length} of ${matches.length} ${filtered ? 'matching changes' : 'changes'}`}</p>
            {pageCount > 1 && <PageButtons label="changes" page={page} pageCount={pageCount} onChange={setPage} />}
          </div>
        </>
      )}
      <ol className="mt-2 min-w-0 divide-y overflow-hidden rounded-lg border bg-white dark:bg-stone-900">
        {displayed.map(({ entry, title, subject, detail }) => (
          <li key={entry.index} className="min-w-0 px-3 py-2 text-sm">
            <div className="flex min-w-0 flex-wrap items-baseline gap-x-3">
              <span className="text-xs text-muted-foreground tabular-nums">{entry.index + 1}</span>
              <span className="font-semibold">{title}</span>
              <span className="min-w-0 font-mono text-xs break-all">{subject}</span>
              {detail && <span className="min-w-0 text-xs break-words text-muted-foreground">{detail}</span>}
              {entry.priority === 'High' && <span className="text-xs font-semibold text-red-700 dark:text-red-300">High priority</span>}
            </div>
            {entry.omissions?.map((omission, index) => <p key={`${omission.field}-${index}`} className="text-xs text-amber-700 dark:text-amber-300">{omission.field.replaceAll('_', ' ')} omitted: {omission.reason.replaceAll('_', ' ')}</p>)}
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer">Record</summary>
              {entry.source && <p className="mt-1 break-all">From {entry.source.document} · <code>{JSON.stringify(entry.source.managed_key)}</code></p>}
              <pre className="mt-1 max-w-full overflow-auto break-words whitespace-pre-wrap">{JSON.stringify(entry.change, null, 2)}</pre>
            </details>
          </li>
        ))}
      </ol>
    </div>
  )
}

/** A phase's changes: listed in full when short, folded and bounded when long. */
export function PhaseChanges({ changes }) {
  const lines = (
    <ul className="mt-2 space-y-1 text-xs">
      {changes.slice(0, PHASE_LINE_LIMIT).map((change, index) => <li key={index} className="rounded-md border bg-white px-3 py-2 font-mono break-words dark:bg-stone-900">{describeChange(change)}</li>)}
      {changes.length > PHASE_LINE_LIMIT && <li className="px-3 py-2">And {changes.length - PHASE_LINE_LIMIT} more.</li>}
    </ul>
  )
  if (changes.length <= PHASE_OPEN_LIMIT) return lines
  return (
    <details className="mt-2 text-xs">
      <summary className="cursor-pointer font-medium">Show {changes.length} changes</summary>
      <div className="max-h-96 overflow-y-auto">{lines}</div>
    </details>
  )
}
