export function withBasePath(basePath, href) {
  if (!href.startsWith('/') || href.startsWith('//')) {
    return href
  }

  return `${basePath}${href}`
}

const PUBLISHED_SITE = 'https://thepartly.github.io/pgroles'

// Every build names the published page, so search engines do not list pull
// request previews or copies of the site at other addresses.
export function canonicalUrl(pathname) {
  return `${PUBLISHED_SITE}${pathname.replace(/\/$/, '')}/`
}
