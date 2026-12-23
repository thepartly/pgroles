import Head from 'next/head'
import Link from 'next/link'

import { PgrolesExplorer } from '@/components/PgrolesExplorer'

export default function ExplorerPage() {
  return (
    <>
      <Head>
        <title>Plan explorer - pgroles docs</title>
        <meta name="description" content="Explore pgroles reconciliation plans locally in your browser." />
      </Head>
      <header className="mb-8">
        <h1 className="font-display text-4xl tracking-[-0.03em] text-stone-950 dark:text-stone-100">Plan explorer</h1>
        <p className="mt-3 max-w-3xl text-muted-foreground">Open a <Link href="/docs/recorded-reviews">recorded CLI review</Link> to browse a plan, or edit the example policy below to try changes against a <Link href="/docs/explorer-snapshots">snapshot</Link>.</p>
      </header>
      <PgrolesExplorer />
    </>
  )
}
