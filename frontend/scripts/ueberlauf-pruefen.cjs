// Prüft alle Seiten der Oberfläche in mehreren Fensterbreiten auf Elemente, die aus
// ihrer Karte (oder aus der Seite) herauslaufen. Läuft in der CI gegen eine frisch
// gestartete Instanz mit Testdaten; Exit-Code 1, wenn etwas überläuft.
//
//   CERTPILOT_URL=https://127.0.0.1:8443 CERTPILOT_USER=admin CERTPILOT_PASSWORD=… \
//     node scripts/ueberlauf-pruefen.cjs
//
// Braucht Playwright mit Chromium (in der CI: npm install --no-save playwright).
const { chromium } = require("playwright")

const BASE = process.env.CERTPILOT_URL || "https://127.0.0.1:8443"
const USER = process.env.CERTPILOT_USER || "admin"
const PASSWORD = process.env.CERTPILOT_PASSWORD || ""
const HEADERS = { "X-CertPilot-Request": "1" }
const WIDTHS = [1440, 1280, 1024, 820, 390]
const PATHS = [
  "/", "/zertifikate", "/zertifikate/neu", "/zertifikate/importieren", "/ziele", "/ziele/neu", "/ziele/1",
  "/dns", "/dns/neu", "/dns/1", "/zuweisungen/neu", "/protokoll", "/einstellungen", "/benutzer", "/sicherung",
  "/module", "/konto", "/ueber", "/hilfe",
]

async function seed(page) {
  // Lange Namen mit Absicht: genau die laufen gern über.
  const dns = await page.request.post(BASE + "/api/dns", {
    headers: HEADERS, data: { module_id: "ionos", name: "DNS-Zugang mit einem recht langen Namen", values: { api_prefix: "beispiel", api_secret: "geheim" } },
  })
  const target = await page.request.post(BASE + "/api/targets", {
    headers: HEADERS,
    data: { module_id: "exchange", name: "Exchange Server mit einem sehr langen Namen " + Date.now(), values: { host: "exchange.ad.example.org", password: "x" } },
  })
  if (!dns.ok() || !target.ok()) throw new Error(`Testdaten: DNS ${dns.status()}, Ziel ${target.status()}`)
}

function findOverflow() {
  const bad = []
  const docOver = document.documentElement.scrollWidth - document.documentElement.clientWidth
  for (const el of document.querySelectorAll("main *")) {
    const box = el.getBoundingClientRect()
    if (!box.width) continue
    const card = el.parentElement && el.parentElement.closest("[data-slot=card], main")
    if (!card) continue
    const outer = card.getBoundingClientRect()
    // In Scroll-Containern (z. B. Tabellen) ist Überlauf gewollt.
    let parent = el.parentElement
    let scrolls = false
    while (parent && parent !== card) {
      const o = getComputedStyle(parent).overflowX
      if (o === "auto" || o === "scroll" || o === "hidden") { scrolls = true; break }
      parent = parent.parentElement
    }
    if (scrolls) continue
    if (box.right > outer.right + 1) {
      const slot = (el.getAttribute("data-slot") || el.className || "").toString().slice(0, 40)
      bad.push(`${el.tagName.toLowerCase()}.${slot} +${Math.round(box.right - outer.right)}px: ${(el.innerText || "").slice(0, 40).replace(/\n/g, " ")}`)
    }
  }
  return { docOver, bad: [...new Set(bad)].slice(0, 6) }
}

;(async () => {
  const browser = await chromium.launch()
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } })
  const page = await context.newPage()
  const login = await page.request.post(BASE + "/api/auth/login", { headers: HEADERS, data: { username: USER, password: PASSWORD } })
  if (!login.ok()) throw new Error(`Anmeldung: ${login.status()}`)
  if (process.argv.includes("--testdaten")) await seed(page)
  const problems = []
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 })
    for (const path of PATHS) {
      await page.goto(BASE + path, { waitUntil: "networkidle" })
      await page.waitForTimeout(300)
      const result = await page.evaluate(findOverflow)
      if (result.docOver > 0 || result.bad.length) problems.push(`${width}px ${path} (Seite +${result.docOver}px)\n   ${result.bad.join("\n   ")}`)
    }
  }
  await browser.close()
  if (problems.length) {
    console.log("Überlauf gefunden:\n" + problems.join("\n"))
    process.exit(1)
  }
  console.log(`Kein Überlauf: ${PATHS.length} Seiten × ${WIDTHS.length} Breiten geprüft.`)
})().catch((err) => { console.error(err); process.exit(1) })
