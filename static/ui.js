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
  if (!response.ok) throw Error(({400:'Check fields and linked alert IDs in this stream.',
    401:'Invalid token',403:'Permission denied',409:'Already exists or changed. Refresh and retry.'})[response.status]
    || 'Request failed · ' + response.status)
  return response.json()
}
function action(fn) {
  return async event => {
    event.preventDefault()
    revision++
    $('error').textContent = ''
    const area = document.querySelector('main')
    $('busy').hidden = false
    area.inert = true
    try { await fn() }
    catch (err) { $('error').textContent = err.message }
    finally {
      area.inert = false
      $('busy').hidden = true
    }
  }
}
async function inspect(alert) {
  const started = revision
  const item = await api('incidents/' + alert.id)
  if (started !== revision || String(item.simulated) !== $('source').value) return
  selected = item.id
  $('report').hidden = role !== 'analyst'
  $('priority').value = item.priority
  $('links').value = item.links.map(a => a.id).join(', ')
  relationships(item)
  document.querySelectorAll('#alerts button').forEach(b => b.classList.toggle('active', b.value === String(selected)))
  $('detail').replaceChildren(node('b', '#' + selected + ' · ' + item.rule),
    node('p', item.reason), node('small', alert.ip + ' · ' + stamp(alert.ts)),
    node('p', item.priority + ' · ' + item.status + ' · ' + (item.owner || 'Unassigned')))
  $('owner').value = item.owner
  $('status').value = item.status
  $('note').value = ''
  $('edit').hidden = role !== 'analyst'
  renderTimeline(item)
}
async function refresh(background = false) {
  const requestRevision = revision
  const source = $('source').value
  const data = await api('dashboard?simulated=' + source)
  if (requestRevision !== revision) return
  renderEndpoints(data.collectors)
  $('sync').textContent = 'Updated ' + new Date().toLocaleTimeString()
  role = data.role
  $('identity').textContent = role
  $('collapse').hidden = false
  document.body.classList.add('signed')
  queue = data.alerts
  $('workspace').hidden = $('exit').hidden = false
  $('login').hidden = true
  $('demo').hidden = view !== 'overview' || role !== 'analyst' || source !== '1'
  const open = data.alerts.filter(a => a.status !== 'Resolved')
  const stats = {'Events': data.total, 'Unresolved': open.length,
    'High severity · open': open.filter(a => a.severity === 'High').length, 'Resolved': data.alerts.length - open.length}
  $('metrics').replaceChildren(...Object.entries(stats).map(([key, value]) => {
    const tile = node('div', key, 'metric')
    tile.append(node('strong', value))
    return tile
  }))
  renderSummary(data)
  if (view !== 'incidents') return
  filterQueue()
  if (background && selected != null) return
  clearCase()
  if (queue.length) await inspect(queue.find(a => a.id === selected) || queue[0])
}

function filterQueue() {
  const term = $('caseSearch').value.toLowerCase()
  const state = $('caseState').value
  const rows = queue.filter(a => (!state || state === a.status) &&
    ('#' + a.id + ' ' + a.rule + ' ' + a.owner + ' ' + a.priority).toLowerCase().includes(term))
  $('alerts').textContent = rows.length ? '' : 'No matching alerts.'
  for (const a of rows) {
    const row = node('button', '', 'row')
    row.value = a.id
    row.classList.toggle('active', a.id === selected)
    const title = node('span', '#' + a.id + ' · ' + a.rule)
    if (a.risk) title.append(node('small', ' · Risk ' + a.risk + ' · ×' + a.hits))
    title.append(node('br',''), node('small', a.ip + ' · ' + stamp(a.ts)))
    row.append(node('b', a.severity, a.severity), title, node('small', a.priority + ' · ' + a.status))
    row.onclick = action(() => inspect(a))
    $('alerts').append(row)
  }
}
$('login').onsubmit = action(async () => {
  token = $('token').value.trim()
  $('token').value = ''
  await refresh()
})
$('exit').onclick = () => location.reload()

$('edit').onsubmit = action(async () => {
  await api('incidents/' + selected, 'PATCH', {
    priority: $('priority').value, links: $('links').value.trim() ? $('links').value.split(',').map(Number) : [],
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
  if (polling || document.hidden || $('workspace').hidden ||
      !(view === 'stream' ? !paused : ['overview','incidents','endpoints'].includes(view) && $('source').value === '0')
      || document.querySelector('main').inert) return
  polling = true
  try {
    if (view === 'stream') await search(page, current, true)
    else await refresh(true)
  }
  catch { $('sync').textContent = 'Live update failed · data may be stale' }
  finally { polling = false }
}, 10000)
