export function PageButtons({ label, page, pageCount, onChange }) {
  return (
    <div className="flex gap-2">
      <button type="button" onClick={() => onChange(page - 1)} disabled={page === 0} className="rounded-md border px-3 py-2 font-semibold disabled:opacity-50">Previous {label}</button>
      <button type="button" onClick={() => onChange(page + 1)} disabled={page + 1 === pageCount} className="rounded-md border px-3 py-2 font-semibold disabled:opacity-50">Next {label}</button>
    </div>
  )
}
