'use strict'
const en = Object.freeze({
  records: 'Records',
  groups: 'Groups',
  publishing: 'Publishing',
  backups: 'Backups',
  security: 'Security',
  enable: 'Enable selected',
  disable: 'Disable selected',
  'remove-records': 'Delete selected',
  pause: 'Pause remote publishing',
  resume: 'Resume remote publishing',
  force: 'Resync',
  republish: 'Republish',
  restored:
    'Downloads and remote publishing are paused. Review restored groups before confirming.',
  paused: 'Remote publishing paused',
  local: 'Local HTTP ready',
  confirm: 'Republish all restored groups and resume downloads?',
  lastVerified: 'Last verified ',
  published: 'Published',
  purgeAndVerifyThisGroup: 'Purge and verify this group?',
  purgeAndVerify: 'Purge and verify',
  checkRemovalAtRemoteOrigins: 'Check removal at remote origins.',
  revokedGroup: 'Revoked group',
  republishEveryGroupWithANew: 'Republish every group with a new timestamp?',
  retryPending: 'Retry pending',
  checkTheSetupTokenFileAnd: 'Check the setup token, file and backup password.',
  chooseAFileAndEnterBoth: 'Choose a file and enter both secrets.',
  restoreAndPause: 'Restore and pause',
  restoreEncryptedBackup: 'Restore encrypted backup',
  setupToken: 'Setup token',
  backupPassword: 'Backup password',
  localBackupSaved: 'Local backup saved.',
  backUpNow: 'Back up now',
  remoteBackup: 'Remote backup · ',
  noBackupRecordedThisSession: 'No backup recorded this session',
  lastLocalBackup: 'Last local backup · ',
  encryptedSnapshotsAreSavedInData:
    'Encrypted snapshots are saved in /data/backups. Keep your backup passwords offline. Restore only during initial setup.',
  selectRecordsFirst: 'Select records first.',
  reviewImport: 'Review import',
  importHosts: 'Import hosts',
  targetGroup: 'Target group',
  pasteHosts: 'Paste hosts',
  exportHosts: 'Export hosts',
  delete: 'Delete',
  rename: 'Rename',
  allEnabledRecordsShareThisURL:
    'All enabled records. Share this URL only with trusted devices.',
  sharedByEveryGroupAlsoAvailable:
    'Shared by every group. Also available separately.',
  createGroup: 'Create group',
  clientConfig: 'Client config',
  newGroup: 'New group',
  ed25519SHA256Fingerprint: 'Ed25519 · SHA-256 fingerprint',
  thisFileContainsTheSharedKey:
    'This file contains the shared key. Keep it private. DNS forwarding is off by default.',
  allIncludesEveryEnabledRecordUse:
    'ALL includes every enabled record. Use only on trusted admin devices.',
  downloadClientYaml: 'Download client.yaml',
  remove: 'Remove',
  moveUp: 'Move up',
  addFallback: 'Add fallback',
  selectAnEntry: 'Select an entry',
  selectAGroup: 'Select a group',
  primaryEntry: 'Primary entry',
  subscriptionGroup: 'Subscription group',
  checkTheDownloadEntriesInServer: 'Check the download entries in server.yaml.',
  groupChanges: 'Group changes',
  affectedGroups: 'Affected groups · ',
  onlyTheCommentWillChange: 'Only the comment will change.',
  reviewChanges: 'Review changes',
  theseGroupsWillPublishNoDNS: 'These groups will publish no DNS records. ',
  saveAndPublish: 'Save and publish',
  saveComment: 'Save comment',
  noChanges: 'No changes.',
  activate: 'Activate ',
  revoke: 'Revoke ',
  disabled: 'Disabled',
  enabled: 'Enabled',
  checkTheAddressAndRecordType: 'Check the address and record type.',
  checkTheHostnameGroupsAndComment:
    'Check the hostname, groups and comment length.',
  addRecord: 'Add record',
  editRecord: 'Edit record',
  type: 'Type',
  comment: 'Comment',
  address: 'Address',
  name: 'Name',
  baseIncludeInEveryGroup: 'BASE · Include in every group',
  dataChangedRefreshToViewChanges: 'Data changed. Refresh to view changes.',
  allEnabledRecords: 'ALL · Enabled records',
  allRecords: 'All records',
  retrying: 'Retrying',
  enableLabel: 'Enable',
  disableLabel: 'Disable',
  edit: 'Edit',
  select: 'Select ',
  rotatingThePSKRequiresANew:
    'Rotating the PSK requires a new client.yaml on devices in the selected group. Enter your current password above to confirm.',
  encryptionKey: 'Encryption key',
  useAtLeast15CharactersSaving:
    'Use at least 15 characters. Saving signs out all other sessions.',
  administratorAccount: 'Administrator account',
  pskRotatedDownloadNewConfigurationFiles:
    'PSK rotated. Download new configuration files for this group.',
  replaceTheSelectedGroupKeyIts:
    'Replace the selected group key? Its clients will need new configuration files.',
  enterYourCurrentPasswordAbove: 'Enter your current password above.',
  selectAGroupLabel: 'Select a group.',
  rotatePSK: 'Rotate PSK',
  rotateKeyForGroup: 'Rotate key for group',
  accountUpdatedOtherSessionsSignedOut:
    'Account updated. Other sessions signed out.',
  passwordsDoNotMatch: 'Passwords do not match.',
  enterYourUsernameCurrentPasswordAnd:
    'Enter your username, current password and new password.',
  saveAccount: 'Save account',
  confirmNewPassword: 'Confirm new password',
  newPassword: 'New password',
  currentPassword: 'Current password',
  username: 'Username',
  tokenExpiredRestartTheServerAnd:
    'Token expired. Restart the server and check its logs for a new token.',
  signIn: 'Sign in',
  createAccount: 'Create account',
  administratorSignIn: 'Administrator sign in',
  setUpHostPublisher: 'Set up HostPublisher',
  connectionFailedCheckTheService: 'Connection failed. Check the service.',
  requestRejected: 'Request rejected',
  requestFailed: 'Request failed.',
  tooManyAttemptsWaitOneMinute: 'Too many attempts. Wait one minute.',
  dataChangedCloseAndRefreshBefore:
    'Data changed. Close and refresh before editing.',
  unauthorized: 'Unauthorized',
  sessionExpired: 'Session expired. Sign in again.',
  signInAgainOrCheckYour: 'Sign in again or check your password.',
  refresh: 'Refresh',
  signOut: 'Sign out',
  enterTheSetupTokenFromThe:
    'Enter the setup token from the server logs. It expires after 15 minutes.',
  chooseAStrongPasswordOfAt:
    'Choose a strong password of at least 15 characters.',
  dnsRecords: 'DNS records',
  addRecordLabel: '+ Add record',
  confirmRestoredDataAndRepublish: 'Confirm restored data and republish',
  allStatuses: 'All statuses',
  selectLabel: 'Select',
  status: 'Status',
  actions: 'Actions',
  close: 'Close',
})
for (const node of document.querySelectorAll('[data-text]'))
  node.textContent = en[node.dataset.text]
const $ = (s) => document.querySelector(s)
const panel = $('#panel'),
  body = $('#body')
let state, csrf, timer, noticeTimer
function el(tag, text, cls) {
  const n = document.createElement(tag)
  if (text != null) n.textContent = text
  if (cls) n.className = cls
  return n
}
function button(text, action, cls) {
  const n = el('button', text, cls)
  n.type = 'button'
  n.onclick = async () => {
    n.disabled = true
    try {
      await action()
    } finally {
      n.disabled = false
    }
  }
  return n
}
function notice(text) {
  const n = $('#notice')
  ;(panel.open ? panel : document.body).append(n)
  n.textContent = text
  n.hidden = false
  clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => (n.hidden = true), 6000)
}
let sessionTimer, sessionDeadline = 0, generation = 0, lastActivity = 0
function checkSession() {
  if (!sessionDeadline || Date.now() < sessionDeadline) return true
  signed(false)
  notice(en.sessionExpired)
  return false
}
function setDeadline(deadline) {
  sessionDeadline = deadline
  clearTimeout(sessionTimer)
  sessionTimer = setTimeout(() => {
    if (checkSession()) setDeadline(deadline)
  }, Math.max(0, deadline - Date.now()))
}
function activity(event) {
  if (!state || !event.isTrusted || document.hidden || !checkSession()) return
  const now = Date.now()
  if (now - lastActivity < 10000) return
  lastActivity = now
  // A network failure must not extend the last confirmed deadline.
  api('activity', '')
}
for (const type of ['pointerdown', 'keydown', 'wheel', 'input'])
  document.addEventListener(type, activity, { capture: true, passive: true })
document.addEventListener('visibilitychange', checkSession)
window.addEventListener('pageshow', checkSession)
window.addEventListener('focus', checkSession)

function signed(on) {
  $('#login').hidden = on
  $('#workspace').hidden = $('nav').hidden = !on
  if (!on) {
    generation++
    clearTimeout(sessionTimer)
    sessionDeadline = lastActivity = 0
    panel.close()
    body.replaceChildren()
    $('#query').value = ''
    $('#filter').replaceChildren()
    $('#enabled').selectedIndex = 0
    $('#count').textContent = $('#summary').textContent = ''
    $('#records').replaceChildren()
    state = null
    csrf = ''
    clearInterval(timer)
  }
}
async function api(path, data) {
  const requestGeneration = generation
  const started = Date.now()
  const r = await fetch(
    '/' + path,
    data === undefined
      ? {}
      : {
          method: 'POST',
          headers: { 'X-CSRF': csrf || '' },
          body: typeof data === 'string' ? data : JSON.stringify(data),
        },
  )
  if (requestGeneration !== generation) throw Error(en.unauthorized)
  if (r.status === 401) {
    signed(false)
    if (path !== 'state') notice(en.signInAgainOrCheckYour)
    throw Error(en.unauthorized)
  }
  if (!r.ok) {
    const msg = await r.text()
    notice(
      r.status === 409
        ? en.dataChangedCloseAndRefreshBefore
        : r.status === 429
          ? en.tooManyAttemptsWaitOneMinute
          : msg || en.requestFailed,
    )
    throw Error(en.requestRejected)
  }
  const result = r.status === 204 ? undefined
    : path === 'client-config' ? await r.blob() : await r.json()
  if (requestGeneration !== generation) throw Error(en.unauthorized)
  if (path === 'state' || path === 'activity') {
    const remaining = Number(r.headers.get('X-Session-Remaining-Ms'))
    if (!Number.isFinite(remaining) || remaining <= 0) {
      signed(false)
      throw Error(en.unauthorized)
    }
    setDeadline(started + remaining)
    if (!checkSession()) throw Error(en.unauthorized)
  }
  if (path === 'state') csrf = r.headers.get('X-CSRF')
  return result
}
window.addEventListener('unhandledrejection', (e) => {
  if (e.reason instanceof TypeError) notice(en.connectionFailedCheckTheService)
  e.preventDefault()
})
function modal(title, ...nodes) {
  $('#heading').textContent = title
  body.replaceChildren(...nodes)
  if (!panel.open) panel.showModal()
}
$('#close').onclick = () => panel.close()
function loginMode(setup, expired = false) {
  $('#setup').hidden = $('#confirm-wrap').hidden = !setup
  $('#token').required = $('#confirm-password').required = setup
  $('#username').value = setup ? 'admin' : ''
  $('#login-title').textContent = setup
    ? en.setUpHostPublisher
    : en.administratorSignIn
  $('#password').autocomplete = setup ? 'new-password' : 'current-password'
  $('#submit-login').textContent = setup ? en.createAccount : en.signIn
  $('#submit-login').disabled = expired
  if (expired) $('#setup-help').textContent = en.tokenExpiredRestartTheServerAnd
}
$('#login').onsubmit = async (e) => {
  e.preventDefault()
  const setup = !$('#setup').hidden
  const data = {
    Username: $('#username').value,
    Password: $('#password').value,
  }
  if (setup) {
    if (data.Password !== $('#confirm-password').value)
      return notice(en.passwordsDoNotMatch)
    data.Token = $('#token').value.trim()
  }
  $('#submit-login').disabled = true
  try {
    await api(setup ? 'setup' : 'login', data)
    $('#login').reset()
    $('#upload').hidden = true
    loginMode(false)
    await refresh()
  } finally {
    $('#submit-login').disabled = false
  }
}
$('#security').onclick = () => {
  const [userLabel, user] = input(en.username, state.Username)
  const secret = (label, autocomplete) => {
    const [l, i] = input(label)
    i.type = 'password'
    i.autocomplete = autocomplete
    return [l, i]
  }
  const [oldLabel, old] = secret(en.currentPassword, 'current-password')
  const [newLabel, next] = secret(en.newPassword, 'new-password')
  const [againLabel, again] = secret(en.confirmNewPassword, 'new-password')
  const save = button(
    en.saveAccount,
    async () => {
      if (!old.value || !user.value || !next.value)
        return notice(en.enterYourUsernameCurrentPasswordAnd)
      if (next.value !== again.value) return notice(en.passwordsDoNotMatch)
      await api('account', {
        Username: user.value,
        Current: old.value,
        Password: next.value,
      })
      panel.close()
      await refresh()
      notice(en.accountUpdatedOtherSessionsSignedOut)
    },
    'primary',
  )
  const [targetLabel, target] = input(en.rotateKeyForGroup, '', 'select')
  options(
    target,
    [['', en.selectAGroup], ...state.Groups.map((g) => [g.ID, g.Name])],
    '',
  )
  const rotate = button(
    en.rotatePSK,
    async () => {
      if (!target.value) return notice(en.selectAGroupLabel)
      if (!old.value) return notice(en.enterYourCurrentPasswordAbove)
      if (!confirm(en.replaceTheSelectedGroupKeyIts)) return
      await api('rotate', {
        Group: target.value,
        Current: old.value,
        Revision: state.Revision,
      })
      panel.close()
      await refresh()
      notice(en.pskRotatedDownloadNewConfigurationFiles)
    },
    'danger',
  )
  modal(
    en.security,
    oldLabel,
    el('h3', en.administratorAccount),
    userLabel,
    newLabel,
    againLabel,
    el('small', en.useAtLeast15CharactersSaving),
    save,
    el('h3', en.encryptionKey),
    el('p', en.rotatingThePSKRequiresANew),
    targetLabel,
    rotate,
  )
}
panel.addEventListener('close', () =>
  body.querySelectorAll('input[type=password]').forEach((i) => (i.value = '')),
)
$('#logout').onclick = async () => {
  await api('logout', '')
  signed(false)
}
$('#refresh').onclick = () => refresh()
function options(select, items, selected) {
  select.replaceChildren(
    ...items.map(
      ([value, text]) => new Option(text, value, false, value === selected),
    ),
  )
}
const key = (r) => r.Name + ' ' + r.Type + ' ' + r.Groups[0]
const names = (r, b = state) =>
  r.Groups.map((id) => b.Groups.find((g) => g.ID === id)?.Name).join(', ')
// Membership is stored only once, even for records inherited from BASE.
const includesRecord = (r, id) =>
  id === 'ALL' || r.Groups.includes('BASE') || r.Groups.includes(id)
const publishedRecords = (b, id) =>
  b.Records.filter((r) => r.Enabled && includesRecord(r, id))
    .map((r) => key(r) + ' ' + r.Address)
    .join('\n')
function render() {
  const q = $('#query').value.trim().toLowerCase(),
    group = $('#filter').value,
    status = $('#enabled').selectedIndex
  const rows = $('#records')
  rows.replaceChildren()
  for (const r of state.Records) {
    const match = q.startsWith('*.')
      ? r.Name.endsWith(q.slice(1).replace(/\.$/, ''))
      : [r.Name, r.Address, r.Comment].some((v) => v.toLowerCase().includes(q))
    if (
      !match ||
      (group &&
        (!includesRecord(r, group) || (group === 'ALL' && !r.Enabled))) ||
      (status && r.Enabled !== (status === 1))
    )
      continue
    const row = el('tr')
    const cell = el('td'),
      box = el('input')
    box.type = 'checkbox'
    box.value = key(r)
    box.setAttribute('aria-label', en.select + r.Name + ' ' + r.Type)
    cell.append(box)
    row.append(cell)
    for (const value of [r.Type, r.Name, r.Address, names(r)])
      row.append(el('td', value))
    const note = el('td')
    if (r.Comment.length > 80) {
      const d = el('details')
      d.append(
        el('summary', r.Comment.slice(0, 60) + '…'),
        el('span', r.Comment),
      )
      note.append(d)
    } else note.textContent = r.Comment
    const badge = el('td')
    badge.append(
      el(
        'span',
        r.Enabled ? en.enabled : en.disabled,
        r.Enabled ? 'badge' : 'badge off',
      ),
    )
    const actions = el('td', '', 'bar')
    actions.append(
      button(en.edit, () => edit(r)),
      button(r.Enabled ? en.disableLabel : en.enableLabel, () =>
        preview({
          Action: 'edit',
          ID: key(r),
          Record: { ...r, Enabled: !r.Enabled },
        }),
      ),
      button(
        en.delete,
        () => preview({ Action: 'delete', ID: key(r) }),
        'danger',
      ),
    )
    row.append(note, badge, actions)
    rows.append(row)
  }
  $('#count').textContent =
    rows.children.length +
    ' of ' +
    state.Records.length +
    ' records · ' +
    state.Groups.length +
    ' groups'
}
for (const id of ['query', 'filter', 'enabled']) $('#' + id).oninput = render
function status() {
  $('#confirm-restore').hidden = !state.Restored
  if (state.Restored || state.Paused) {
    $('#summary').textContent = state.Restored ? en.restored : en.paused
    return
  }
  const tasks = state.Status.flatMap((p) => p.Tasks)
  const pending = tasks.filter((t) => t.Phase !== 'done')
  $('#summary').textContent =
    (!tasks.length
      ? en.local
      : pending.length
        ? (pending.some((t) => t.Error) ? en.retrying : en.publishing) +
          ' · ' +
          pending.length +
          ' pending'
        : en.published) + ' · Entry checks only'
}
async function refresh() {
  const s = await api('state')
  state = s
  signed(true)
  options(
    $('#filter'),
    [
      ['', en.allRecords],
      ...s.Groups.map((g) => [
        g.ID,
        g.ID === 'ALL' ? en.allEnabledRecords : g.Name,
      ]),
    ],
    $('#filter').value,
  )
  render()
  status()
  clearInterval(timer)
  if (s.Status.some((p) => p.Tasks.some((t) => t.Phase !== 'done')))
    timer = setInterval(async () => {
      const next = await api('state')
      if (state?.Revision !== next.Revision) {
        clearInterval(timer)
        notice(en.dataChangedRefreshToViewChanges)
        return
      }
      state.Status = next.Status
      status()
      if (next.Status.every((p) => p.Tasks.every((t) => t.Phase === 'done')))
        clearInterval(timer)
    }, 2500)
}
function choices(selected = []) {
  const n = el('fieldset')
  n.append(el('legend', en.groups))
  for (const g of state.Groups) {
    if (g.ID === 'ALL') continue
    const l = el('label'),
      i = el('input')
    i.type = 'checkbox'
    i.value = g.ID
    i.checked = selected.includes(g.ID)
    l.append(i, g.ID === 'BASE' ? en.baseIncludeInEveryGroup : g.Name)
    n.append(l)
  }
  const base = n.querySelector('input[value="BASE"]')
  if (base) {
    base.onchange = () => {
      for (const input of n.querySelectorAll('input')) {
        if (input === base) continue
        if (base.checked) input.checked = false
        input.disabled = base.checked
      }
    }
    base.onchange()
  }
  return n
}
const checked = (n) =>
  Array.from(n.querySelectorAll(':checked'), (i) => i.value)
function input(label, v = '', tag = 'input') {
  const l = el('label', label),
    i = el(tag)
  i.value = v
  l.append(i)
  return [l, i]
}
function edit(old) {
  const [nl, n] = input(en.name, old?.Name),
    [al, a] = input(en.address, old?.Address),
    [cl, c] = input(en.comment, old?.Comment, 'textarea'),
    [tl, t] = input(en.type, '', 'select')
  options(
    t,
    [
      ['A', 'A'],
      ['AAAA', 'AAAA'],
    ],
    old?.Type,
  )
  const groups = choices(old?.Groups),
    enabled = el('input')
  enabled.type = 'checkbox'
  enabled.checked = old?.Enabled ?? true
  const l = el('label')
  l.append(enabled, ' Enabled')
  modal(
    old ? en.editRecord : en.addRecord,
    tl,
    nl,
    al,
    groups,
    cl,
    l,
    button(
      en.reviewChanges,
      () => {
        const host = n.value.replace(/\.$/, '')
        if (
          host.length > 253 ||
          !host
            .split('.')
            .every((x) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(x)) ||
          !checked(groups).length ||
          [...c.value].length > 1024
        )
          return notice(en.checkTheHostnameGroupsAndComment)
        if (
          t.value === 'A'
            ? !/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(a.value) ||
              a.value.split('.').some((o) => +o > 255)
            : !a.value.includes(':') || !/^[a-f0-9:.]+$/i.test(a.value)
        )
          return notice(en.checkTheAddressAndRecordType)
        return preview({
          Action: old ? 'edit' : 'add',
          ID: old ? key(old) : '',
          Record: {
            Name: n.value,
            Type: t.value,
            Address: a.value,
            Groups: checked(groups),
            Comment: c.value,
            Enabled: enabled.checked,
          },
        })
      },
      'primary',
    ),
  )
}
$('#add').onclick = () => edit()
function summary(r, b) {
  return [
    key(r),
    r.Address,
    r.Enabled ? en.enabled : en.disabled,
    names(r, b),
    r.Comment,
  ].join(' · ')
}
async function preview(change) {
  change.Revision = state.Revision
  const next = await api('preview', change),
    lines = [],
    empty = [],
    affected = new Set()
  let commentOnly = change.Action === 'edit'
  for (const g of state.Groups) {
    const after = next.Groups.find((v) => v.Path === g.Path)
    if (!after) lines.push(en.revoke + g.Name)
    else if (g.Name !== after.Name) lines.push(g.Name + ' → ' + after.Name)
    if (after) {
      const was = publishedRecords(state, g.ID),
        now = publishedRecords(next, after.ID)
      if (was !== now) affected.add(after.Name)
      if (was && !now) empty.push(after.Name)
    } else affected.add(g.Name)
  }
  for (const g of next.Groups)
    if (!state.Groups.some((v) => v.Path === g.Path)) {
      affected.add(g.Name)
      lines.push(en.activate + g.Name)
    }
  for (const k of new Set([...state.Records, ...next.Records].map(key))) {
    const before = state.Records.find((r) => key(r) === k),
      after = next.Records.find((r) => key(r) === k)
    if (JSON.stringify(before) === JSON.stringify(after)) continue
    if (
      !before ||
      !after ||
      JSON.stringify({ ...before, Comment: '' }) !==
        JSON.stringify({ ...after, Comment: '' })
    )
      commentOnly = false
    if (before) {
      lines.push('− ' + summary(before, state))
    }
    if (after) {
      lines.push('+ ' + summary(after, next))
    }
  }
  if (!lines.length) {
    notice(en.noChanges)
    return
  }
  const confirm = button(
    commentOnly ? en.saveComment : en.saveAndPublish,
    async () => {
      await api('commit', change)
      panel.close()
      await refresh()
    },
    'primary',
  )

  const warning = el(
    'p',
    empty.length ? en.theseGroupsWillPublishNoDNS + empty.join(', ') : '',
    'danger',
  )
  modal(
    en.reviewChanges,
    el(
      'p',
      commentOnly
        ? en.onlyTheCommentWillChange
        : affected.size
          ? en.affectedGroups + [...affected].join(', ')
          : en.groupChanges,
    ),
    el('pre', lines.join('\n')),
    warning,
    confirm,
  )
}
$('#client').onclick = async () => {
  await refresh()
  const { Groups, ClientEntries, VerificationKey } = state
  if (!ClientEntries.length)
    return modal(en.clientConfig, el('p', en.checkTheDownloadEntriesInServer))
  const [groupLabel, group] = input(en.subscriptionGroup, '', 'select')
  const [entryLabel, entry] = input(en.primaryEntry, '', 'select')
  options(
    group,
    [['', en.selectAGroup], ...Groups.map((g) => [g.ID, g.Name])],
    '',
  )
  options(
    entry,
    [['', en.selectAnEntry], ...ClientEntries.map((b) => [b, b])],
    '',
  )
  const fallback = el('div'),
    add = button(en.addFallback, () => {
      const row = el('div', null, 'bar'),
        select = el('select')
      options(
        select,
        ClientEntries.filter(
          (v) => v !== entry.value && !ordered().includes(v),
        ).map((v) => [v, v]),
        '',
      )
      if (!select.value) return
      row.append(
        select,
        button(en.moveUp, () => {
          if (row.previousSibling)
            fallback.insertBefore(row, row.previousSibling)
        }),
        button(en.remove, () => row.remove()),
      )
      fallback.append(row)
    })
  const ordered = () =>
    Array.from(fallback.querySelectorAll('select'), (s) => s.value)
  const hint = el('p')
  const download = button(
    en.downloadClientYaml,
    async () => {
      const blob = await api('client-config', {
        Group: group.value,
        Base: entry.value,
        Fallback: ordered(),
      })
      const link = el('a')
      link.download = 'client.yaml'
      link.href = URL.createObjectURL(blob)
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 30000)
    },
    'primary',
  )
  function update() {
    hint.textContent =
      group.value === 'ALL' ? en.allIncludesEveryEnabledRecordUse : ''
    hint.hidden = !hint.textContent
    download.disabled = !group.value || !entry.value
  }
  group.onchange = update
  entry.onchange = () => {
    fallback.replaceChildren()
    update()
  }
  update()
  modal(
    en.clientConfig,
    groupLabel,
    entryLabel,
    fallback,
    add,
    hint,
    el('p', en.thisFileContainsTheSharedKey),
    download,
    el('small', en.ed25519SHA256Fingerprint),
    el('code', VerificationKey.Fingerprint, 'fingerprint'),
  )
}
function manage() {
  const [label, name] = input(en.newGroup)
  modal(
    en.groups,
    button(en.clientConfig, () => $('#client').click()),
    label,
    button(
      en.createGroup,
      () => preview({ Action: 'create', Name: name.value }),
      'primary',
    ),
  )
  for (const g of state.Groups) {
    const row = el('div', '', 'bar'),
      i = el('input')
    i.value = g.Name
    if (g.ID === 'BASE' || g.ID === 'ALL') {
      row.append(
        el('strong', g.Name),
        el(
          'small',
          g.ID === 'BASE'
            ? en.sharedByEveryGroupAlsoAvailable
            : en.allEnabledRecordsShareThisURL,
        ),
      )
    } else
      row.append(
        i,
        button(en.rename, () =>
          preview({ Action: 'rename', ID: g.ID, Name: i.value }),
        ),
        button(
          en.delete,
          () => preview({ Action: 'remove', ID: g.ID }),
          'danger',
        ),
      )
    const link = el('a', en.exportHosts)
    link.href = '/hosts?group=' + encodeURIComponent(g.ID)
    row.append(link)
    body.append(row)
  }
}
$('#groups').onclick = manage
$('#transfer').onclick = () => {
  const file = el('input')
  file.type = 'file'
  const [l, text] = input(en.pasteHosts, '', 'textarea')
  text.rows = 7
  file.onchange = async () => {
    if (file.files.length)
      text.value = new TextDecoder('utf-8', { fatal: true }).decode(
        await file.files[0].arrayBuffer(),
      )
  }
  const [label, group] = input(en.targetGroup, '', 'select')
  options(
    group,
    state.Groups.filter((g) => g.ID !== 'ALL').map((g) => [g.ID, g.Name]),
    '',
  )
  modal(
    en.importHosts,
    file,
    l,
    label,
    button(en.reviewImport, () =>
      preview({ Action: 'import', Text: text.value, Groups: [group.value] }),
    ),
  )
}
$('#records-tab').onclick = () => refresh()
for (const Action of ['enable', 'disable', 'remove-records']) {
  $('#bulk').append(
    button(en[Action], () => {
      const IDs = Array.from(
        document.querySelectorAll('#records input:checked'),
        (v) => v.value,
      )
      if (!IDs.length) return notice(en.selectRecordsFirst)
      return preview({ Action, IDs })
    }),
  )
}
$('#backups').onclick = async () => {
  await refresh()
  modal(
    en.backups,
    el('p', en.encryptedSnapshotsAreSavedInData),
    el(
      'small',
      state.LastBackup
        ? en.lastLocalBackup + new Date(state.LastBackup).toLocaleString()
        : en.noBackupRecordedThisSession,
    ),
    el('small', en.remoteBackup + state.RemoteBackup),
    button(en.backUpNow, async () => {
      await api('backup-now', {})
      panel.close()
      await refresh()
      notice(en.localBackupSaved)
    }),
  )
}
$('#confirm-restore').onclick = async () => {
  if (confirm(en.confirm)) {
    await api('commit', { Revision: state.Revision, Action: 'confirm' })
    await refresh()
  }
}
$('#upload').onclick = () => {
  const [l, p] = input(en.backupPassword)
  p.type = 'password'
  const [tl, token] = input(en.setupToken, $('#token').value)
  token.type = 'password'
  const file = el('input')
  file.type = 'file'
  modal(
    en.restoreEncryptedBackup,
    tl,
    l,
    file,
    button(en.restoreAndPause, async () => {
      if (!file.files.length || !token.value || !p.value)
        return notice(en.chooseAFileAndEnterBoth)
      const response = await fetch('/restore', {
        method: 'POST',
        headers: {
          'X-Setup-Token': token.value,
          'X-Backup-Password': JSON.stringify(p.value).replace(
            /[^ -~]/g,
            (v) => '\\u' + v.charCodeAt(0).toString(16).padStart(4, '0'),
          ),
        },
        body: file.files[0],
      })
      if (!response.ok) return notice(en.checkTheSetupTokenFileAnd)
      location.reload()
    }),
  )
}
$('#details').onclick = () => {
  const run = async (Action) => {
    await api('commit', { Action, Revision: state.Revision })
    panel.close()
    await refresh()
  }
  modal(
    en.publishing,
    ...['retry', 'force', 'republish', state.Paused ? 'resume' : 'pause'].map(
      (action) =>
        button(en[action] || en.retryPending, () => {
          if (action !== 'republish' || confirm(en.republishEveryGroupWithANew))
            return run(action)
        }),
    ),
  )
  for (const p of state.Status) {
    const g = state.Groups.find((v) => v.Path === p.Path)
    body.append(
      el('h3', g?.Name || en.revokedGroup),
      el(
        'small',
        g
          ? new Date(p.Published).toLocaleString()
          : en.checkRemovalAtRemoteOrigins,
      ),
    )
    if (g)
      body.append(
        button(en.purgeAndVerify, async () => {
          if (confirm(en.purgeAndVerifyThisGroup)) {
            await api('commit', {
              Action: 'purge',
              ID: g.ID,
              Revision: state.Revision,
            })
            panel.close()
            await refresh()
          }
        }),
      )
    for (const t of p.Tasks) {
      const age = Math.max(0, Math.floor(Date.now() / 1000) - t.Since)
      body.append(
        el(
          'pre',
          [
            t.Base,
            t.Phase === 'done'
              ? en.published
              : t.Phase + ' · ' + age + 's ' + t.Error,
            en.lastVerified +
              (t.Verified
                ? new Date(t.Verified * 1000).toLocaleString()
                : 'never'),
            t.LastVerified,
          ].join('\n'),
          t.Phase !== 'done' && age > 60 ? 'danger' : '',
        ),
      )
    }
  }
}
api('setup').then(({ setup, expired, restore }) => {
  $('#upload').hidden = !restore || expired
  loginMode(setup, expired)
  if (setup) signed(false)
  else return refresh()
})
