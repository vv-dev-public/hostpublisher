import chrome from '@sparticuz/chromium'
import { chromium } from 'playwright'
import fs from 'node:fs'
import { createHash } from 'node:crypto'

const { password, token, secret } = JSON.parse(fs.readFileSync(0, 'utf8'))
const browser = await chromium.launch({
  args: [
    ...chrome.args.filter((a) => !a.includes('disable-web-security')),
    '--ignore-certificate-errors-spki-list=' + process.argv[3],
  ],
  executablePath: await chrome.executablePath(),
})
try {
  const p = await browser.newPage()
  p.setDefaultTimeout(10000)
  p.on('pageerror', (e) => console.log('page error', e.name))

  const click = async (name) =>
    p.getByRole('button', { name, exact: true }).first().click()
  const save = async () => {
    await click('Save and publish')
    await p.locator('dialog').waitFor({ state: 'hidden' })
  }
  await p.goto(process.argv[2])
  if (secret) {
    await click('Restore encrypted backup')
    await p.locator('dialog').getByLabel('Setup token').fill(token)
    await p.getByLabel('Backup password').fill(secret)
    await p.locator('dialog input[type=file]').setInputFiles(process.argv[4])
    await click('Restore and pause')
    await p.getByRole('button', { name: 'Sign in', exact: true }).waitFor()
    console.log('browser restore PASS')
  } else {
    await p.fill('#token', token)
    await p.fill('#password', password)
    await p.fill('#confirm-password', password)
    await click('Create account')
    await click('Sign out')
    await p.fill('#username', 'admin')
    await p.fill('#password', password)
    await click('Sign in')
    await click('Groups')
    await p.getByLabel('New group').fill('West')
    await click('Create group')
    await save()
    await click('+ Add record')
    await p.getByLabel('Name', { exact: true }).fill('api.hp.test')
    await p.getByLabel('Address').fill('192.0.2.1')
    await p.getByLabel('West').check()
    await click('Review changes')
    await save()
    await click('Edit')
    await p.getByLabel('Address').fill('192.0.2.2')
    await click('Review changes')
    await save()
    await click('Disable')
    await p.getByText(/These groups/).waitFor()
    await save()
    await click('Enable')
    await save()
    await click('Import hosts')
    await p
      .locator('textarea')
      .fill('2001:db8::1 api.hp.test v2.api.hp.test # <script>bad</script>')
    await p.getByLabel('Target group').selectOption({ label: 'West' })
    await click('Review import')
    await save()
    await p.fill('#query', '*.api.hp.test')
    if ((await p.locator('tbody tr').count()) !== 1) throw Error('suffix')
    await p.fill('#query', '')
    if ((await p.evaluate(async () => (await fetch('/backup')).status)) !== 404)
      throw Error('backup exposed')
    await click('Backups')
    await click('Back up now')
    await p.locator('dialog').waitFor({ state: 'hidden' })
    await click('Groups')
    for (const name of ['BASE', 'ALL']) {
      const row = p
        .getByRole('dialog')
        .getByText(name, { exact: true })
        .locator('..')
      if (
        (await row.getByRole('button', { name: /Copy URL/ }).count()) !== 0 ||
        (await row.getByRole('button', { name: /Delete|Rename/ }).count())
      )
        throw Error('system controls')
    }
    await click('Close')
    await click('Edit')
    await p.getByLabel(/BASE ·/).check()
    const west = p.getByLabel('West')
    if (
      (await west.isChecked()) ||
      !(await west.isDisabled()) ||
      (await p.locator('input[value="ALL"]').count())
    )
      throw Error('BASE exclusivity')
    await click('Review changes')
    await save()
    await p.selectOption('#filter', 'BASE')
    if ((await p.locator('tbody tr').count()) !== 1) throw Error('base filter')
    await click('Disable')
    await p.getByText(/These groups/).waitFor()
    const warning = await p.locator('#body .danger').textContent()
    if (
      !warning.includes('BASE') ||
      warning.includes('ALL') ||
      warning.includes('West')
    )
      throw Error('empty groups')
    await save()
    await p.selectOption('#filter', 'ALL')
    if ((await p.locator('tbody tr').count()) !== 2) throw Error('ALL filter')
    await click('Publishing')
    await click('Close')
    await click('Security')
    await p.getByLabel('Current password').fill(password)
    await p.getByLabel('Rotate key for group').selectOption('ALL')
    p.once('dialog', (d) => d.accept())
    await click('Rotate PSK')
    await p.locator('dialog').waitFor({ state: 'hidden' })
    const snapshot = await p.evaluate(async () =>
      (await fetch('/state')).json(),
    )
    const entries = snapshot.ClientEntries
    if (entries.length !== 1) throw Error('missing entries')
    await click('Client config')
    const group = p.getByLabel('Subscription group')
    const entry = p.getByLabel('Primary entry')
    const download = p.getByRole('button', { name: 'Download client.yaml' })
    await download.waitFor()
    if (await download.isEnabled()) throw Error('selection required')
    const pub = snapshot.VerificationKey.PublicKey
    const raw = Buffer.from(pub, 'base64')
    const fp = createHash('sha256')
      .update(raw)
      .digest('hex')
      .toUpperCase()
      .match(/../g)
      .join(':')
    if (
      raw.length !== 32 ||
      fp !== (await p.locator('.fingerprint').textContent())
    )
      throw Error('fingerprint')
    for (const g of snapshot.Groups) {
      await group.selectOption(g.ID)
      for (const base of entries) {
        await entry.selectOption(base)
        const pending = p.waitForEvent('download')
        await download.click()
        const file = await pending
        const yaml = fs.readFileSync(await file.path(), 'utf8')
        if (
          !yaml.includes('download_path: "' + g.Path + '"') ||
          !yaml.includes('base_url: "' + base + '"') ||
          !yaml.includes('fallback: []') ||
          !yaml.includes(pub) ||
          !/^psk: "[a-zA-Z0-9+/]{43}="$/m.test(yaml)
        )
          throw Error('template')
        if (g.ID === 'ALL') await file.saveAs(process.argv[5])
      }
    }
    await click('Close')
    await click('Sign out')
    await p.locator('#login').waitFor()
    await p.clock.install()
    await p.goto(process.argv[4])
    await p.fill('#username', 'admin')
    await p.fill('#password', password)
    await click('Sign in')
    await p.locator('#workspace').waitFor()
    await p.clock.fastForward(50 * 60 * 1000)
    const renewed = p.waitForResponse((r) => r.url().endsWith('/activity'))
    await click('Security')
    if ((await renewed).status() !== 204) throw Error('activity rejected')
    await p.getByLabel('Current password').fill(password)
    await p.clock.fastForward(11 * 60 * 1000)
    if (!(await p.locator('#workspace').isVisible())) throw Error('early timeout')
    await p.clock.fastForward(50 * 60 * 1000)
    await p.locator('#login').waitFor()
    if (await p.locator('#workspace').isVisible() ||
        await p.locator('#records tr, #body input, #filter option, dialog[open]').count())
      throw Error('session details retained')
    console.log('browser HTTPS, HTTP and idle timeout PASS')
  }
} finally {
  await browser.close()
}
