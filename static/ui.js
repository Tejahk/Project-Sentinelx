const $ = id => document.getElementById(id)
let named = false, admin = false, selected, token, role, revision = 0, polling = false
const stamp = ts => new Date(ts * 1000).toLocaleString()
function node(tag, text, cls = '') {
  const n = document.createElement(tag)
  n.textContent = text
  n.className = cls
  return n
}
async function api(path, method = 'GET', body) {
  const response = await fetch('/api/' + path, {
    method, headers: {...(token ? {Authorization: 'Bearer ' + token} : {}), 'Content-Type': 'application/json'},
    body: JSON.stringify(body)
  })
  if (response.status === 401 && named && path !== 'login') location.reload()
  if (path.startsWith('builder')) {
    if (response.status===400) throw Error('Invalid rule. Check groups, field types, operators and numeric limits.')
    if (response.status===409) throw Error('Rule name or version conflict, or 20 rules already exist. Refresh before retrying.')
  }
  if (path.startsWith('lab') && response.status===409) {
    throw Error(path.startsWith('lab/reset') ? 'Unlink this run from other cases before resetting.' :
      'The lab has 25 active runs. Ask an admin to reset one before continuing.')
  }
  if (!response.ok) throw Error(({400:'Check fields and linked alert IDs in this stream.',
    401:'Invalid credentials',429:'Too many requests. Wait one minute.',403:'Permission denied',409:'Already exists or changed. Refresh and retry.'})[response.status]
    || 'Request failed · ' + response.status)
  return path.includes('/report?format=') ? response.blob() : response.json()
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
  if (selected !== item.id) $('caseSteps').parentElement.scrollTop = 0
  selected = item.id
  $('exports').hidden = $('report').hidden = role !== 'analyst'
  $('priority').value = item.priority
  $('links').value = item.links.map(a => a.id).join(', ')
  relationships(item)
  document.querySelectorAll('#alerts button').forEach(b => b.classList.toggle('active', b.value === String(selected)))
  $('detail').replaceChildren(node('b', '#' + selected + ' · ' + item.rule),
    node('p', item.reason), node('small', alert.ip + ' · ' + stamp(alert.ts)),
    node('p', item.priority + ' · ' + item.status + ' · ' + (item.owner || 'Unassigned')))
  $('detail').append(node('p',item.due ? 'SLA · ' + item.sla + ' · Due ' + stamp(item.due) : 'SLA · No detection timestamp', item.sla === 'Breached' ? 'High' : ''))
  $('escalate').hidden = item.status === 'Resolved' || item.priority === 'P1'
  $('owner').value = item.owner
  $('status').value = item.status
  $('note').value = ''
  $('edit').hidden = role !== 'analyst'
  renderTimeline(item)
  lifecycle(item, $('caseSteps'))
  assistantPanel(item, $('caseAI'))
}
async function refresh(background = false) {
  const requestRevision = revision
  const source = $('source').value
  const data = await api('dashboard?simulated=' + source + (graphRun && source==='1' ? '&run='+graphRun : ''))
  if (requestRevision !== revision) return
  renderEndpoints(data.collectors)
  $('sync').textContent = 'Updated ' + new Date().toLocaleTimeString()
  admin = data.role === 'admin'
  role = admin ? 'analyst' : data.role
  $('identity').textContent = [data.username,data.role].filter(Boolean).join(' · ')
  $('owners').replaceChildren(...data.owners.map(name => new Option(name,name)))
  timing(data)
  if (view === 'endpoints') await services(data.accounts, requestRevision)
  if (requestRevision !== revision) return
  $('collapse').hidden = false
  document.body.classList.add('signed')
  queue = data.alerts
  $('workspace').hidden = $('exit').hidden = false
  $('login').hidden = true
  $('demo').hidden = view !== 'overview' || role !== 'analyst' || source !== '1'
  const open = data.alerts.filter(a => a.status !== 'Resolved')
  const recent = data.metrics.trend
  const series = rows => {
    const buckets = new Map(recent.map(t=>[t.ts,0]))
    for (const a of rows) {
      const ts = Math.floor(a.detected/3600)*3600
      if (a.detected != null && buckets.has(ts)) buckets.set(ts,buckets.get(ts)+1)
    }
    return [...buckets.values()]
  }
  const high = open.filter(a=>a.severity==='High')
  const resolved = queue.filter(a=>a.status==='Resolved')
  const stats = [
    ['Event stream', data.total, 'stream',data.trend.map(t=>t.count)],
    ['Active incidents',open.length,'incidents',series(open)],
    ['High severity · open',high.length,'Incident',series(high)],
    ['Resolved',resolved.length,'attack',series(resolved)]
  ]
  $('metrics').replaceChildren(...stats.map(([title,value,icon,points],index)=>{
    const tile=node('div','','metric')
    const label=node('span', title)
    label.prepend(symbol(icon,15))
    tile.append(label,node('strong',value.toLocaleString()),spark(points,'m'+index))
    return tile
  }))
  const online = data.collectors.filter(c=>c.online && c.health==='ok').length
  $('clock').classList.toggle('degraded',source==='0' && (!online || online<data.collectors.length))
  $('clock').textContent = source==='0' ? online+' / '+data.collectors.length+' Windows collectors healthy' :
    'Simulation · '+data.total.toLocaleString()+' events'
  renderSummary(data)
  if (view === 'overview') graph.refresh(data,source,!background)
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
    row.append(node('b', a.severity, a.severity), title, node('small', a.priority + ' · ' + a.status + (a.sla === 'Breached' ? ' · Overdue' : '')))
    row.onclick = action(() => inspect(a))
    $('alerts').append(row)
  }
}
$('login').onsubmit = action(async () => {
  const username = $('username').value.trim()
  const password = $('token').value
  $('token').value = ''
  token = ''
  named = !!username
  if (named) {
    const session = await api('login','POST',{username,password})
    token = session.token
    setTimeout(() => location.reload(), session.expires_in*1000)
  } else token = password.trim()
  await refresh()
})
$('exit').onclick = async () => {
  try { if (named) await api('logout','POST') } finally { location.reload() }
}
$('escalate').onclick = () => {
  $('priority').value = 'P1'
  $('status').value = 'Investigating'
  $('note').focus()
}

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
  const live = $('source').value === '0'
  const active = view==='overview' || (view==='stream' && !paused) ||
    (live && ['feeds','incidents','endpoints'].includes(view))
  if (!active || polling || document.hidden || $('workspace').hidden || document.querySelector('main').inert) return
  polling = true
  try {
    if (view==='feeds') await loadFeeds()
    else if (view === 'stream') await search(page, current, true)
    else await refresh(true)
  }
  catch { $('sync').textContent = 'Update failed · data may be stale' }
  finally { polling = false }
}, 10000)
