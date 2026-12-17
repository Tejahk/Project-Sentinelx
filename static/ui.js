const $ = id => document.getElementById(id)
let token, selected, role, revision = 0, polling = false
const stamp = ts => new Date(ts * 1000).toLocaleString()
function node(tag, text, cls = '') {
  const n = document.createElement(tag)
  n.textContent = text
  n.className = cls
  return n
}
async function api(path, method = 'GET', body) {
  const response = await fetch('/api/' + path, {
    method, headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
    body: JSON.stringify(body)
  })
  if (!response.ok) throw Error(response.status === 401 ? 'Invalid token' : 'Request failed · ' + response.status)
  return response.json()
}
function action(fn) {
  return async event => {
    event.preventDefault()
    revision++
    $('error').textContent = ''
    const area = document.querySelector('main')
    area.inert = true
    try { await fn() }
    catch (err) { $('error').textContent = err.message }
    finally { area.inert = false }
  }
}
async function inspect(alert) {
  const item = await api('incidents/' + alert.id)
  selected = item.id
  document.querySelectorAll('#alerts button').forEach(b => b.classList.toggle('active', b.value === String(selected)))
  $('detail').replaceChildren(node('b', '#' + selected + ' · ' + item.rule),
    node('p', item.reason), node('small', alert.ip + ' · ' + stamp(alert.ts)),
    node('p', item.status + ' · ' + (item.owner || 'Unassigned')))
  $('owner').value = item.owner
  $('status').value = item.status
  $('note').value = ''
  $('edit').hidden = role !== 'analyst'
  $('notes').replaceChildren(...item.notes.map(n => node('p', stamp(n.ts) + ' — ' + n.body)))
}
async function refresh(background = false) {
  const requestRevision = revision
  const source = $('source').value
  if (!background) {
    $('workspace').hidden = true
    $('login').hidden = false
  }
  const data = await api('dashboard?simulated=' + source)
  if (requestRevision !== revision) return
  $('devices').hidden = source !== '0'
  $('health').textContent = data.collectors.length ? '' : 'No collectors registered.'
  for (const c of data.collectors) {
    $('health').append(node('div', [c.hostname, c.online ? 'Online' : 'Offline',
      c.health, c.build ? 'Windows build ' + c.build : 'Awaiting heartbeat',
      c.seen ? 'Last seen ' + stamp(c.seen) : 'Never seen', c.accepted + ' ingested'].join(' · '), 'row'))
  }
  $('sync').textContent = 'Updated ' + new Date().toLocaleTimeString()
  role = data.role
  $('workspace').hidden = $('exit').hidden = false
  $('login').hidden = true
  $('demo').hidden = role !== 'analyst' || source !== '1'
  const open = data.alerts.filter(a => a.status !== 'Resolved')
  const stats = {'Events': data.total, 'Unresolved': open.length,
    'High priority': open.filter(a => a.severity === 'High').length, 'Resolved': data.alerts.length - open.length}
  $('metrics').replaceChildren(...Object.entries(stats).map(([key, value]) => {
    const tile = node('div', key, 'metric')
    tile.append(node('strong', value))
    return tile
  }))
  $('alerts').textContent = data.alerts.length ? '' : 'No alerts in this source.'
  for (const a of data.alerts) {
    const row = node('button', '', 'row')
    row.value = a.id
    row.classList.toggle('active', a.id === selected)
    const title = node('span', a.rule)
    title.append(node('br',''), node('small', a.ip + ' · ' + stamp(a.ts)))
    row.append(node('b', a.severity, a.severity), title, node('small', a.status))
    row.onclick = action(() => inspect(a))
    $('alerts').append(row)
  }
  $('events').replaceChildren(...data.events.map(e =>
    node('div', [e.simulated ? 'Simulated' : 'Live', stamp(e.ts), e.kind,
      ...(e.hostname ? [e.hostname, 'Security ' + e.event_id, 'Record ' + e.record_id,
        'Logon type ' + e.logon_type, 'Masked source'] : []),
      e.ip, e.account || e.port].join(' · '), 'row')))
  if (background) return
  $('detail').textContent = 'No alert selected.'
  $('edit').hidden = true
  $('notes').replaceChildren()
  if (data.alerts.length) await inspect(data.alerts.find(a => a.id === selected) || data.alerts[0])
}
$('login').onsubmit = action(async () => {
  token = $('token').value.trim()
  $('token').value = ''
  await refresh()
})
$('exit').onclick = () => location.reload()
$('refresh').onclick = $('source').onchange = action(() => refresh())
$('edit').onsubmit = action(async () => {
  await api('incidents/' + selected, 'PATCH', {
    owner: $('owner').value, status: $('status').value, note: $('note').value
  })
  await refresh()
})
$('demo').onclick = action(async () => {
  const samples = await (await fetch('/assets/demo.json')).json()
  for (const sample of samples) await api('events', 'POST', sample)
  await refresh()
})

// Poll the live queue without replacing an analyst's in-progress investigation.
setInterval(async () => {
  if (polling || document.hidden || $('workspace').hidden || $('source').value !== '0'
      || document.querySelector('main').inert) return
  polling = true
  try { await refresh(true) }
  catch { $('sync').textContent = 'Live update failed · data may be stale' }
  finally { polling = false }
}, 10000)
