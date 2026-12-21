import { useEffect, useSyncExternalStore } from 'react'
import { IconDeviceDesktop, IconMoon, IconSun } from '@tabler/icons-react'
import { Button } from '@partly/pitstop/button'
import { Menu, MenuContent, MenuGroup, MenuItem } from '@partly/pitstop/menu'

const themes = [
  { id: 'light', name: 'Light', icon: IconSun },
  { id: 'dark', name: 'Dark', icon: IconMoon },
  { id: 'system', name: 'System', icon: IconDeviceDesktop },
]

// The `data-theme` attribute is the source of truth: the inline script in
// `_document` sets it before hydration, and its observer persists changes and
// toggles the `dark` class.
function subscribeToTheme(onChange) {
  const observer = new MutationObserver(onChange)
  observer.observe(document.documentElement, {
    attributeFilter: ['data-theme'],
  })
  return () => observer.disconnect()
}

function getTheme() {
  return document.documentElement.getAttribute('data-theme') ?? 'system'
}

function getServerTheme() {
  return 'system'
}

export function ThemeSelector({ className, ...props }) {
  const theme = useSyncExternalStore(subscribeToTheme, getTheme, getServerTheme)

  // A theme picked in another tab arrives as a storage event.
  useEffect(() => {
    let handler = () => {
      document.documentElement.setAttribute(
        'data-theme',
        window.localStorage.theme ?? 'system'
      )
    }
    window.addEventListener('storage', handler)
    return () => window.removeEventListener('storage', handler)
  }, [])

  function selectTheme(keys) {
    let [next] = keys
    if (!next) return
    document.documentElement.setAttribute('data-theme', next)
  }

  return (
    <Menu {...props}>
      <Button
        variant="outline"
        size="icon"
        aria-label="Theme"
        className={className}
      >
        {/* Which glyph shows is decided in CSS from the attributes the inline
            theme script sets, so the button renders the same on the server. */}
        <IconSun className="hidden text-amber-600 [[data-theme=light]_&]:block" />
        <IconMoon className="hidden text-teal-500 [[data-theme=dark]_&]:block" />
        <IconSun className="hidden text-muted-foreground [:not(.dark)[data-theme=system]_&]:block" />
        <IconMoon className="hidden text-muted-foreground [.dark[data-theme=system]_&]:block" />
      </Button>
      <MenuContent className="w-36" aria-label="Theme">
        <MenuGroup
          aria-label="Theme"
          selectionMode="single"
          selectedKeys={[theme]}
          onSelectionChange={selectTheme}
        >
          {themes.map((option) => (
            <MenuItem key={option.id} id={option.id} textValue={option.name}>
              <option.icon />
              {option.name}
            </MenuItem>
          ))}
        </MenuGroup>
      </MenuContent>
    </Menu>
  )
}
