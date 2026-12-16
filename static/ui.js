const $ = id => document.getElementById(id)
let token, selected, role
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
async function refresh() {
  const source = $('source').value
  $('workspace').hidden = true
  $('login').hidden = false
  const data = await api('dashboard?simulated=' + source)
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
    const title = node('span', a.rule)
    title.append(node('br',''), node('small', a.ip + ' · ' + stamp(a.ts)))
    row.append(node('b', a.severity, a.severity), title, node('small', a.status))
    row.onclick = action(() => inspect(a))
    $('alerts').append(row)
  }
  $('events').replaceChildren(...data.events.map(e =>
    node('div', [stamp(e.ts), e.kind, e.ip, e.account || e.port].join('   ·   '), 'row')))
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
$('refresh').onclick = $('source').onchange = action(refresh)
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
