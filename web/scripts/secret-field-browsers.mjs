// What a browser's own password manager and accessibility tree make of
// SecretField, in the shapes of our forms. The results are in
// docs/ui/secret-field.md.
//
// Not part of the automatic checks: test browsers run with their password
// manager switched off, and this script has to switch it on through internal
// pages that change between versions. Run it by hand after changing the field:
//
//   CHROME=/path/to/chrome FIREFOX=/path/to/firefox node scripts/secret-field-browsers.mjs
//
// It uses a new, empty browser profile, a made-up sign-in and localhost only.
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from '@playwright/test'
import { build } from 'vite'

const WEB = resolve(fileURLToPath(import.meta.url), '../..')
const KEY = 'example-key-0123456789'
const work = mkdtempSync(join(tmpdir(), 'secret-field-'))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// Each shape: [other fields, number of keys, what is typed].
const SHAPES = {
  'one key': [[], 1],
  'name and key': [['title'], 1],
  'address and key': [['url'], 1],
  'user name and secret': [['user'], 1],
  'two keys': [[], 2],
}
const names = ['a sign-in (control)', ...Object.keys(SHAPES)]

/** The real component, with the texts' fallbacks instead of the catalog. */
async function bundle() {
  writeFileSync(
    join(work, 'i18n.ts'),
    `export const useTranslation = () => ({ t: (k, f, v) => String(f ?? k).replace(/\\{(\\w+)\\}/g, (_, n) => v?.[n]) })`
  )
  writeFileSync(
    join(work, 'entry.tsx'),
    `import { createElement as h, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { SecretField } from '@/features/shared/components/secret-field'
const shape = JSON.parse(document.getElementById('shape').textContent)
function Key({ name }) { const [v, set] = useState(''); return h('label', null, name, h(SecretField, { name, value: v, onChange: (e) => set(e.target.value) })) }
function Page() {
  const [saved, setSaved] = useState(false)
  if (saved) return 'saved'
  const send = async (e) => { e.preventDefault(); await fetch('/save', { method: 'POST' }); setSaved(true) }
  return h('form', { onSubmit: send },
    shape.control && h('input', { type: 'email', name: 'email', autoComplete: 'username' }),
    shape.control && h('input', { type: 'password', name: 'key', autoComplete: 'current-password' }),
    shape.fields.map((n) => h('input', { key: n, type: 'text', name: n })),
    Array.from({ length: shape.keys }, (_, i) => h(Key, { key: i, name: i ? 'key' + (i + 1) : 'key' })),
    h('button', { id: 'save' }, 'Save'))
}
createRoot(document.getElementById('root')).render(h(Page))`
  )
  const out = await build({
    configFile: false,
    root: WEB,
    logLevel: 'error',
    define: { 'process.env.NODE_ENV': '"production"' },
    resolve: {
      alias: [
        { find: '@/context/i18n-provider', replacement: join(work, 'i18n.ts') },
        { find: /^@\//, replacement: join(WEB, 'src') + '/' },
        { find: /^react$/, replacement: join(WEB, 'node_modules/react') },
        { find: /^react-dom\/client$/, replacement: join(WEB, 'node_modules/react-dom/client.js') },
      ],
    },
    build: { write: false, minify: false, rollupOptions: { input: join(work, 'entry.tsx') } },
  })
  return [out].flat()[0].output.find((o) => o.type === 'chunk').code
}

function shapeOf(i) {
  if (i === 0) return { control: true, fields: [], keys: 0 }
  const [fields, keys] = SHAPES[names[i]]
  return { fields, keys }
}
function typedFor(i) {
  const { control, fields, keys } = shapeOf(i)
  if (control) return { email: 'new@example.com', key: KEY }
  return Object.fromEntries([
    ...fields.map((f) => [f, f === 'url' ? 'https://service.example.com' : 'example']),
    ['key', KEY],
    ...(keys > 1 ? [['key2', KEY + 'x']] : []),
  ])
}

const code = await bundle()
const server = http.createServer((req, res) => {
  if (req.url === '/save') return void res.end('{}')
  if (req.url === '/app.js') {
    res.setHeader('content-type', 'text/javascript')
    return void res.end(code)
  }
  const i = Number(req.url.slice(2))
  res.setHeader('content-type', 'text/html')
  // The one utility class that matters here; the pages carry no other style.
  res.end(`<!doctype html><meta charset="utf-8"><title>form</title>
<style>.\\[-webkit-text-security\\:disc\\]{-webkit-text-security:disc}.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}</style>
<div id="root"></div><script type="application/json" id="shape">${JSON.stringify(shapeOf(i || 0))}</script>
<script type="module" src="/app.js"></script>`)
})
await new Promise((r) => server.listen(0, '127.0.0.1', r))
const site = `http://localhost:${server.address().port}`
const report = (browser, saved, i, filled, offer, tree) =>
  console.log(
    [browser, saved ? 'a sign-in is saved' : 'nothing saved', names[i]].join(' | ').padEnd(64),
    `filled: ${filled.join(', ') || 'nothing'} | offered: ${offer}${tree ? ` | tree: ${tree}` : ''}`
  )

async function runChromium(exe) {
  for (const saved of [false, true]) {
    for (let i = 0; i < names.length; i++) {
      const profile = mkdtempSync(join(work, 'chrome-'))
      const port = 9400 + i + (saved ? 50 : 0)
      const child = spawn(
        exe,
        [
          '--headless=new',
          '--no-sandbox',
          '--no-first-run',
          '--password-store=basic',
          `--remote-debugging-port=${port}`,
          `--user-data-dir=${profile}`,
          'about:blank',
        ],
        { stdio: 'ignore' }
      )
      try {
        let browser
        for (let n = 0; n < 60 && !browser; n++) {
          browser = await chromium
            .connectOverCDP(`http://127.0.0.1:${port}`)
            .catch(() => sleep(500))
        }
        const context = browser.contexts()[0]
        if (saved) {
          const manager = await context.newPage()
          await manager.goto('chrome://password-manager/passwords')
          await manager.evaluate(
            (url) =>
              // eslint-disable-next-line no-undef
              chrome.passwordsPrivate.addPassword({
                url,
                username: 'old@example.com',
                password: 'example-password',
                note: '',
                useAccountStore: false,
              }),
            site + '/'
          )
          await manager.close()
        }
        const log = await context.newPage()
        await log.goto('chrome://password-manager-internals')
        const page = await context.newPage()
        await page.goto(`${site}/f${i}`)
        await page.waitForSelector('#save')
        await sleep(800)
        const filled = await page.evaluate(() =>
          [...document.querySelectorAll('input')]
            .filter((e) => e.matches(':autofill'))
            .map((e) => e.name)
        )
        for (const [name, value] of Object.entries(typedFor(i))) {
          await page.fill(`[name=${name}]`, '')
          await page.locator(`[name=${name}]`).pressSequentially(value)
        }
        const cdp = await context.newCDPSession(page)
        const { nodes } = await cdp.send('Accessibility.getFullAXTree')
        const key = nodes.filter((n) => n.role?.value === 'textbox').at(-1)
        const tree = key.value?.value?.includes(KEY) ? 'the value' : 'dots'
        await page.click('#save')
        await sleep(1500)
        const text = await log.evaluate(() => document.body.innerText)
        report(
          'Chromium',
          saved,
          i,
          filled,
          /Show password prompt|Decision: ASK/.test(text) ? 'yes' : 'no',
          `${tree}; ${key.description?.value ?? 'no description'}`
        )
        await browser.close().catch(() => {})
      } finally {
        child.kill()
        await new Promise((r) =>
          child.exitCode === null && child.signalCode === null ? child.once('exit', r) : r()
        )
      }
    }
  }
}

/** Marionette, Firefox's own remote control: it can read the save prompt. */
async function connectFirefox(port) {
  let socket
  for (let n = 0; n < 80 && !socket; n++) {
    await sleep(500)
    socket = await new Promise((r) => {
      const s = net.connect(port, '127.0.0.1', () => r(s))
      s.on('error', () => r(undefined))
    })
  }
  if (!socket) throw new Error('Firefox did not answer')
  const waiting = new Map()
  let buffer = Buffer.alloc(0)
  let last = 0
  socket.on('data', (data) => {
    buffer = Buffer.concat([buffer, data])
    for (;;) {
      const colon = buffer.indexOf(':')
      const size = Number(buffer.subarray(0, colon))
      if (colon < 0 || buffer.length < colon + 1 + size) return
      const message = JSON.parse(buffer.subarray(colon + 1, colon + 1 + size))
      buffer = buffer.subarray(colon + 1 + size)
      if (!Array.isArray(message)) continue
      const [, id, error, result] = message
      const [done, fail] = waiting.get(id) ?? []
      if (error) fail?.(new Error(error.message))
      else done?.(result)
    }
  })
  return (name, parameters = {}) =>
    new Promise((done, fail) => {
      waiting.set(++last, [done, fail])
      const text = JSON.stringify([0, last, name, parameters])
      socket.write(`${Buffer.byteLength(text)}:${text}`)
    })
}

async function runFirefox(exe) {
  const profile = mkdtempSync(join(work, 'firefox-'))
  const port = 28931
  writeFileSync(
    join(profile, 'user.js'),
    `user_pref("marionette.port", ${port});\nuser_pref("accessibility.force_disabled", 0);\n`
  )
  const child = spawn(
    exe,
    [
      '--headless',
      '--marionette',
      '--remote-allow-system-access',
      '--no-remote',
      '--profile',
      profile,
      'about:blank',
    ],
    { stdio: 'ignore', env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } }
  )
  try {
    const call = await connectFirefox(port)
    await call('WebDriver:NewSession')
    const context = (value) => call('Marionette:SetContext', { value })
    const inside = async (body) => {
      await context('chrome')
      const script = `const done = arguments[arguments.length - 1]; (async () => { ${body} })().then(done, (e) => done('error: ' + e))`
      const { value } = await call('WebDriver:ExecuteAsyncScript', {
        script,
        args: [],
        sandbox: 'system',
      })
      await context('content')
      return value
    }
    const element = async (css) =>
      Object.values(
        (await call('WebDriver:FindElement', { using: 'css selector', value: css })).value
      )[0]
    for (const saved of [false, true]) {
      await inside(`for (const k of ['signon.rememberSignons', 'signon.autofillForms']) Services.prefs.setBoolPref(k, true)
        if (${saved}) { const Login = Components.Constructor('@mozilla.org/login-manager/loginInfo;1', Ci.nsILoginInfo, 'init')
          await Services.logins.addLoginAsync(new Login('${site}', '${site}', null, 'old@example.com', 'example-password', '', '')) }`)
      for (let i = 0; i < names.length; i++) {
        await call('WebDriver:Navigate', { url: `${site}/f${i}` })
        await sleep(1000)
        const filled = (
          await call('WebDriver:ExecuteScript', {
            script: `return [...document.querySelectorAll('input')].filter((e) => e.value).map((e) => e.name)`,
            args: [],
          })
        ).value
        for (const [name, value] of Object.entries(typedFor(i))) {
          const id = await element(`[name=${name}]`)
          await call('WebDriver:ElementClear', { id })
          await call('WebDriver:ElementSendKeys', { id, text: value })
        }
        const tree =
          await inside(`const service = Cc['@mozilla.org/accessibilityService;1'].getService(Ci.nsIAccessibilityService)
          await new Promise((r) => setTimeout(r, 800)); let last = 'no field'
          const walk = (a) => { if (/entry|password/.test(service.getStringRole(a.role))) last = (a.value.includes('${KEY}') ? 'the value' : 'dots') + '; ' + (a.description || 'no description'); for (let c = a.firstChild; c; c = c.nextSibling) walk(c) }
          walk(service.getAccessibleFor(gBrowser.selectedBrowser)); return last`)
        await call('WebDriver:ElementClick', { id: await element('#save') })
        await sleep(1000)
        const offer = await inside(
          `const n = PopupNotifications.getNotification('password', gBrowser.selectedBrowser); const label = n?.mainAction?.label; n?.remove(); return label ? 'yes' : 'no'`
        )
        report('Firefox', saved, i, filled, offer, tree)
      }
    }
  } finally {
    child.kill()
    await new Promise((r) => child.once('exit', r))
  }
}

try {
  if (process.env.CHROME) await runChromium(process.env.CHROME)
  if (process.env.FIREFOX) await runFirefox(process.env.FIREFOX)
  if (!process.env.CHROME && !process.env.FIREFOX)
    console.log('Set CHROME or FIREFOX to a browser.')
} finally {
  server.close()
  rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 })
}
process.exit(0)
