// The README's pictures: straight captures of the demo page, as it runs.
//
//   make shots                    builds the binary and the demo, installs Playwright, runs this
//   node shots.mjs [built demo]   the same without those builds (default: ../../../pages)
//
// The built demo is a static folder. This script serves it on a free local port, opens it in
// headless Chromium in its night theme and its day theme, uses the page's own controls (a sample
// is chosen, a lane is opened) and photographs a part of the page at twice its size. Nothing is
// drawn over a capture and nothing is staged around it. The only work done on the pixels is the
// frame: the corners are rounded and a hairline in GitHub's own border colour is drawn, so the
// picture sits on GitHub's page in either theme.
//
// Needs Node 20 or newer, this folder's one package (Playwright, with its Chromium) and
// ImageMagick 7 (`magick`). Raw captures go to ../build, which git ignores.
import { execFileSync } from 'node:child_process'
import { createReadStream, existsSync, mkdirSync, readdirSync, statSync } from 'node:fs'
import { createServer } from 'node:http'
import { extname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const HERE = fileURLToPath(new URL('.', import.meta.url))
const PAGES = resolve(process.argv[2] ?? join(HERE, '..', '..', '..', 'pages'))
const OUT = resolve(HERE, '..')
const RAW = join(OUT, 'build')

const SCALE = 2 // device pixels to one CSS pixel
const RADIUS = 10 // CSS pixels
const HAIRLINE = { dark: '#30363d', light: '#d0d7de' } // GitHub's border colour in each theme
const THEMES = ['dark', 'light']

// Each picture: how wide the page is, which sample it reads, which lane is open, and the part
// that is kept: the full width of the page, from the top of one element to the bottom of
// another. `above` and `below` keep that many more CSS pixels of the page on either side.
const SHOTS = [
  // What a visitor sees first: the verdict as a counted sentence, and the cartouche beside it.
  { name: 'hero', width: 1120, sample: 'shop-1', from: '.mast', to: '.picker', below: 40 },
  // The chart of the same server: three lanes ufw never allowed, then one of each other kind.
  { name: 'chart', width: 1120, sample: 'shop-1', from: '#chart', to: '#tcp-111', above: 28 },
  // One packet to port 5432, followed rule by rule.
  { name: 'passage', width: 1120, sample: 'shop-1', lane: 'tcp-5432', from: '#tcp-5432', to: '#tcp-5432-passage .packet', below: 20 },
  // The same server read without root: nothing is decided, and the page says so.
  { name: 'unread', width: 1120, sample: 'shop-1, no root', from: '#top', to: '.picker', below: 40 },
  // A gateway with hand-written nftables rules: a set of senders, VPN peers, ports passed on.
  { name: 'gateway', width: 1120, sample: 'edge-1', from: '#chart', to: '#chart', above: 28 },
]

if (!existsSync(join(PAGES, 'index.html')) || !existsSync(join(PAGES, 'seaward.wasm'))) {
  console.error(`shots: no built demo in ${PAGES} (run "make demo" first)`)
  process.exit(1)
}
mkdirSync(RAW, { recursive: true })

// ---------- the demo, served from its folder ----------

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.wasm': 'application/wasm',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.snapshot': 'text/plain; charset=utf-8',
}

/** Serves the built demo, and beside it whatever `extra` maps a path to (a file, or a page as text). */
function serve(extra = {}) {
  const server = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url, 'http://x').pathname)
    const made = extra[path]
    if (typeof made === 'string' && !existsSync(made)) {
      res.writeHead(200, { 'content-type': MIME['.html'] }).end(made)
      return
    }
    const file = made ?? join(PAGES, path.endsWith('/') ? path + 'index.html' : path)
    if (!made && !file.startsWith(PAGES + sep)) return void res.writeHead(403).end()
    if (!existsSync(file) || !statSync(file).isFile()) return void res.writeHead(404).end()
    res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream', 'cache-control': 'no-store' })
    createReadStream(file).pipe(res)
  })
  return new Promise((ready) => server.listen(0, '127.0.0.1', () => ready({ url: `http://127.0.0.1:${server.address().port}`, stop: () => new Promise((done) => server.close(done)) })))
}

// ---------- the page, in one theme ----------

/** A page of the demo in one theme. The page keeps its theme in storage and reads it before the first paint. */
async function open(browser, url, theme, width, height = 900) {
  const context = await browser.newContext({
    viewport: { width, height },
    deviceScaleFactor: SCALE,
    colorScheme: theme,
    // the passage is drawn step by step as a lane opens; a still wants it drawn
    reducedMotion: 'reduce',
  })
  await context.addInitScript((t) => localStorage.setItem('seaward:theme', t), theme)
  const page = await context.newPage()
  const said = []
  page.on('console', (m) => (m.type() === 'error' || m.type() === 'warning') && said.push(m.text()))
  page.on('pageerror', (e) => said.push(e.message))
  await page.goto(url)
  await page.locator('.lanes .lane').first().waitFor()
  return { context, page, said }
}

/** Chooses a sample with the page's own switcher and waits for its report. */
async function choose(page, title) {
  const button = page.locator('.picker-list button', { hasText: new RegExp(`^${title}$`) })
  if ((await button.getAttribute('aria-pressed')) !== 'true') {
    await button.click()
    await page.locator('.picker-list button[aria-pressed="true"]', { hasText: new RegExp(`^${title}$`) }).waitFor()
    await page.locator('.picker-busy').waitFor({ state: 'detached' })
  }
}

/** The part of the page from the top of `from` to the bottom of `to`, in CSS pixels of the whole page. */
async function part(page, { from, to, above = 0, below = 0 }) {
  return page.evaluate(
    ({ from, to, above, below }) => {
      const box = (css) => {
        const el = document.querySelector(css)
        if (!el) throw new Error(`nothing on the page matches ${css}`)
        return el.getBoundingClientRect()
      }
      const top = box(from).top + scrollY - above
      const bottom = box(to).bottom + scrollY + below
      return { x: 0, y: Math.round(top), width: document.documentElement.clientWidth, height: Math.round(bottom - top) }
    },
    { from, to, above, below },
  )
}

// ---------- the frame ----------

/** Rounds the corners of a capture, draws the hairline and writes it as lossless WebP. */
function frame(raw, out, theme) {
  const [w, h] = execFileSync('magick', ['identify', '-format', '%w %h', raw], { encoding: 'utf8' }).split(' ').map(Number)
  const r = RADIUS * SCALE
  const line = SCALE // one CSS pixel
  const inset = line / 2
  execFileSync('magick', [
    raw,
    // everything outside the rounded rectangle becomes transparent
    '(', '-size', `${w}x${h}`, 'xc:black', '-fill', 'white', '-draw', `roundrectangle 0,0 ${w - 1},${h - 1} ${r},${r}`, ')',
    '-alpha', 'off', '-compose', 'CopyOpacity', '-composite',
    // the hairline, just inside the edge
    '(', '-size', `${w}x${h}`, 'xc:none', '-fill', 'none', '-stroke', HAIRLINE[theme], '-strokewidth', String(line),
    '-draw', `roundrectangle ${inset},${inset} ${w - 1 - inset},${h - 1 - inset} ${r - inset},${r - inset}`, ')',
    '-compose', 'Over', '-composite',
    '-strip', '-define', 'webp:lossless=true', '-define', 'webp:method=6', out,
  ])
}

// ---------- the pictures ----------

const only = process.env.ONLY?.split(',')
const site = await serve()
const browser = await chromium.launch()
try {
  for (const shot of SHOTS) {
    if (only && !only.includes(shot.name)) continue
    for (const theme of THEMES) {
      const { context, page, said } = await open(browser, `${site.url}/`, theme, shot.width)
      await choose(page, shot.sample)
      if (shot.lane) {
        await page.locator(`#${shot.lane} > a.lane`).click()
        await page.locator(`#${shot.lane}-passage`).waitFor()
      }
      await page.evaluate(() => document.fonts.ready)
      // the pointer rests where nothing reacts to it, and nothing keeps the focus ring
      await page.mouse.move(0, 0)
      await page.evaluate(() => document.activeElement instanceof HTMLElement && document.activeElement.blur())
      const clip = await part(page, shot)
      const raw = join(RAW, `${shot.name}-${theme}.png`)
      await page.screenshot({ path: raw, fullPage: true, clip, animations: 'disabled', caret: 'hide' })
      frame(raw, join(OUT, `${shot.name}-${theme}.webp`), theme)
      if (said.length) throw new Error(`${shot.name}, ${theme}: the page complained: ${said.join(' | ')}`)
      console.log(`${shot.name}-${theme}.webp  ${clip.width} x ${clip.height} CSS px`)
      await context.close()
    }
  }
} finally {
  await browser.close()
  await site.stop()
}

// ---------- the plate for link cards ----------

// social.png, 1280 x 640: what GitHub and chat programs show when the repository or the demo is
// linked. A flat ground in the page's own night colour, the name and the promise in the page's
// own typeface, and one straight capture of the verdict as the page prints it.
const PROMISE = 'Which ports on this server can really be reached from outside, and the rule that decides each one.'

function plate(fonts) {
  return `<!doctype html><meta charset="utf-8"><style>
@font-face { font-family: 'Instrument Sans'; src: url('/assets/${fonts.upright}') format('woff2'); font-weight: 400 700; font-stretch: 75% 100%; }
* { margin: 0; box-sizing: border-box; }
body { width: 1280px; height: 640px; background: #0a141f; color: #d3dbe2; font-family: 'Instrument Sans', sans-serif;
  display: grid; grid-template-columns: 1fr 690px; column-gap: 44px; align-items: center; padding: 0 56px; }
h1 { display: flex; align-items: center; gap: 18px; font-size: 76px; font-weight: 600; font-stretch: 84%; letter-spacing: -0.022em; line-height: 1; }
h1 img { width: 64px; height: 64px; }
p { margin-top: 30px; font-size: 32px; line-height: 1.32; color: #99a6b2; text-wrap: balance; }
.shot { display: block; width: 690px; border: 1px solid ${HAIRLINE.dark}; border-radius: ${RADIUS}px; }
</style>
<div><h1><img src="/favicon.svg" alt="">Seaward</h1><p>${PROMISE}</p></div>
<img class="shot" src="/__verdict.png" alt="">`
}

if (!only || only.includes('social')) {
  const fonts = { upright: readdirSync(join(PAGES, 'assets')).find((f) => /^instrument-sans-latin-.*\.woff2$/.test(f)) }
  const verdict = join(RAW, 'social-verdict.png')
  const site = await serve({ '/__verdict.png': verdict, '/__plate.html': plate(fonts) })
  const browser = await chromium.launch()
  try {
    // the verdict, on a page as wide as its place in the plate, so it is set there at its own size
    const { context, page } = await open(browser, `${site.url}/`, 'dark', 690)
    await page.evaluate(() => document.fonts.ready)
    await page.screenshot({ path: verdict, fullPage: true, clip: await part(page, { from: '#verdict-h', to: '.detail', above: 30, below: 32 }), animations: 'disabled' })
    await context.close()
    const card = await browser.newContext({ viewport: { width: 1280, height: 640 }, deviceScaleFactor: 1 })
    const sheet = await card.newPage()
    await sheet.goto(`${site.url}/__plate.html`, { waitUntil: 'networkidle' })
    await sheet.evaluate(() => document.fonts.ready)
    await sheet.screenshot({ path: join(OUT, 'social.png') })
    execFileSync('magick', [join(OUT, 'social.png'), '-strip', '-define', 'png:compression-level=9', join(OUT, 'social.png')])
    console.log('social.png  1280 x 640')
  } finally {
    await browser.close()
    await site.stop()
  }
}

const total = readdirSync(OUT).filter((f) => f.endsWith('.webp') || f.endsWith('.png')).reduce((n, f) => n + statSync(join(OUT, f)).size, 0)
console.log(`docs/readme: ${(total / 1024).toFixed(0)} kB of pictures`)
