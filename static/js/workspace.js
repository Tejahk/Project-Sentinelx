let queue = [], paused = false
const compact = matchMedia('(max-width: 760px)')
const icons = {
  quality:'M3 3v18h18 M7 17v-5 M12 17V7 M17 17v-8 M5 9l6-6 5 2 5-3',
  feeds:'M3 4h18v6H3z M3 14h18v6H3z M6 7h2 M6 17h2',
  builder:'M3 3h6v6H3z M15 15h6v6h-6z M3 15h6v6H3z M6 9v6 M9 6h9v9',
  lab:'M8 3h8 M10 3v7l-7 11h18l-7-11V3 M7 15h10',
  copilot:'M10 3 13 10 20 13 13 16 10 23 7 16 1 13 7 10Z M19 1v7 M16 5h7',
  intel:'M12 2a10 10 0 1 0 .01 0 M2 12h20 M12 2q-9 10 0 20 9-10 0-20',
  soar:'M3 3h6v6H3z M15 15h6v6h-6z M6 9v9h9 M18 15V6H9',
  overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  stream:'M2 12h5l3-9 4 18 3-9h5',
  endpoints:'M3 4h18v13H3z M12 17v4 M8 21h8',
  incidents:'M12 3 2 21h20z M12 9v5 M12 17v.3',
  hunt:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6',
  indicators:'M12 5a7 7 0 1 0 .01 0 M12 2v6 M12 16v6 M2 12h6 M16 12h6',
  rules:'M3 7h6m4 0h8M3 17h11m4 0h3 M9 5h4v4H9z M14 15h4v4h-4z',
  attack:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6',
  audit:'M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h3'
}
function svg(tag, attrs) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag)
  for (const [key,value] of Object.entries(attrs)) el.setAttribute(key,value)
  return el
}
for (const tab of tabs) {
  const label = tab.textContent
  const icon = svg('svg', {viewBox:'0 0 24 24', width:18, height:18, 'aria-hidden':true})
  icon.append(svg('path', {d:icons[tab.dataset.page]}))
  tab.title = label
  tab.setAttribute('aria-label',label)
  tab.replaceChildren(icon, node('span',label))
}
function collapse(closed) {
  document.body.classList.toggle('collapsed', closed)
  $('collapse').setAttribute('aria-expanded',String(!closed))
}
function restoreLayout() {
  let closed = compact.matches
  try { closed ||= localStorage.getItem('sx.sidebar') === 'closed' } catch {}
  collapse(closed)
}
restoreLayout()
compact.addEventListener('change', restoreLayout)
$('collapse').onclick = () => {
  const closed = !document.body.classList.contains('collapsed')
  collapse(closed)
  if (!compact.matches) {
    try { localStorage.setItem('sx.sidebar', closed ? 'closed' : 'open') } catch {}
  }
}

function table(target, columns, rows, message) {
  const root = $(target)
  if (!rows.length) {
    root.replaceChildren(node('p',message,'empty'))
    return
  }
  const grid = node('table','')
  const headings = grid.createTHead().insertRow()
  for (const title of columns) headings.append(node('th',title))
  const body = grid.createTBody()
  for (const cells of rows) {
    const row = body.insertRow()
    cells.forEach((value,index)=>{
      const cell=row.insertCell()
      if (target==='feedTable') cell.dataset.label=columns[index]
      cell.append(value ?? 'N/A')
    })
  }
  const scroll = node('div','','scroll')
  scroll.append(grid)
  root.replaceChildren(scroll)
}

function renderEndpoints(collectors) {
  table('health',['Endpoint','Connection','Ingestion','Windows build','Last heartbeat','Accepted'],
    collectors.map(c => [button(c.hostname, () => pivot(c.hostname)),
      node('b',c.online ? 'Online':'Offline', c.online ? '' : 'High'),
      node('span',c.health, c.health === 'ok' ? '' : 'Medium'), c.build,
      c.seen ? stamp(c.seen) : 'Never',c.accepted]),
    $('source').value === '1' ? 'Select Live events to see registered collectors.' : 'No collectors registered.')
}

function renderSummary(data) {
  notifications(data.alerts)
  const chart = svg('svg',{viewBox:'0 0 600 148',role:'img','aria-label':'Hourly event counts'})
  const peak = Math.max(1,...data.trend.map(t => t.count))
  for (const y of [12,64,116]) chart.append(svg('path',{d:'M0 '+y+'H600',stroke:'#203031'}))
  for (const [i,t] of data.trend.entries()) {
    const h = t.count ? Math.max(3,104*t.count/peak) : 0
    const bar = svg('rect',{x:i*25+3,y:116-h,width:18,height:h,rx:2,fill:'#48c4b5'})
    const title = svg('title',{})
    title.textContent = stamp(t.ts) + ' · ' + t.count + ' events'
    bar.append(title)
    chart.append(bar)
    if (i%4 === 0) {
      const label = svg('text',{x:i*25+2,y:137,fill:'#9fb2ca','font-size':12})
      label.textContent = new Date(t.ts*1000).toTimeString().slice(0,5)
      chart.append(label)
    }
  }
  const sum = data.trend.reduce((n,t) => n+t.count,0)
  $('trend').replaceChildren(node('small',sum ? sum + ' events · Peak ' + peak + ' per hour' :
    'No events in these intervals.'), chart)
  const ring = svg('svg',{viewBox:'0 0 120 120',role:'img','aria-label':'Incident severity distribution'})
  const total = data.alerts.length
  const legend = node('div','')
  let offset = 0
  const circle = {cx:60,cy:60,r:47,fill:'none','stroke-width':12,pathLength:100}
  ring.append(svg('circle',{...circle,stroke:'#213032'}))
  for (const [level,color] of [['High','#ff777d'],['Medium','#eab362']]) {
    const count = data.alerts.filter(a => a.severity === level).length
    const part = total ? 100*count/total : 0
    if (part) ring.append(svg('circle',{...circle,stroke:color,'stroke-dasharray':part+' 100',
      'stroke-dashoffset':-offset,transform:'rotate(-90 60 60)'}))
    offset += part
    legend.append(node('p',level + '   ' + count,level))
  }
  const number = svg('text',{x:60,y:67,'text-anchor':'middle',fill:'white','font-size':22})
  number.textContent = total
  ring.append(number)
  legend.append(node('small',total ? 'All incidents':'No incidents'))
  $('severity').replaceChildren(ring,legend)
  table('queue',['Incident','Severity','Priority','Risk','Owner','State','Detected'],
    data.alerts.slice(0,6).map(a => [button('#'+a.id+'  '+a.rule,()=>openCase(a.id)),
      node('b',a.severity,a.severity),a.priority,a.risk,a.owner || 'Unassigned',a.status,stamp(a.detected ?? a.ts)]),
    'No incidents in this stream.')
  table('events',['Time','Event','Endpoint','Source','Account / port'],
    data.events.slice(0,8).map(e => [stamp(e.ts),node('span', [e.event_id,e.kind].filter(Boolean).join(' '),
      e.kind==='failure'?'High':''),e.hostname,e.ip,e.account || e.port]),'No activity in this stream.')
}

async function openCase(id) {
  // A failed dashboard request must never leave the previous editor bound to this ID.
  clearCase()
  selected = id
  $('caseSearch').value = $('caseState').value = ''
  await navigate('incidents')
  $('detail').scrollIntoView({block:'nearest'})
}
function clearCase() {
  $('detail').textContent = 'Select an alert to review evidence.'
  $('edit').hidden = $('exports').hidden = $('report').hidden = true
  $('notes').replaceChildren()
  $('connections').replaceChildren()
  $('caseSteps').replaceChildren()
  $('caseAI').replaceChildren()
}
async function pivot(value) {
  $('query').reset()
  $('query').elements.q.value = value
  await navigate('hunt')
}
function relationships(item) {
  const links = node('div','','chips')
  for (const a of item.links) links.append(button('#'+a.id+' '+a.rule,()=>openCase(a.id)))
  const panel = node('details','')
  panel.append(node('summary','Related activity · ' + item.related.length + ' of up to 20'))
  const identities = node('div','','chips')
  for (const key of ['hostname','account','ip']) {
    const values = new Set(item.evidence.map(e=>e[key]).filter(Boolean))
    for (const value of values) identities.append(button(key+' · '+value,()=>pivot(value)))
  }
  panel.append(identities)
  for (const e of item.related) {
    const reasons = ['host','account','ip'].filter(k => e['same_'+k])
    const row = evidenceRow(e)
    row.querySelector('summary').append(node('small',' · Shared '+reasons.join(', ')))
    panel.append(row)
  }
  $('connections').replaceChildren(links,panel)
}
async function loadAudit() {
  const data = await api(scoped('activity'))
  table('history',['Time','Actor','Activity','Case'],data.entries.map(e=>[
    stamp(e.ts),e.actor,e.action,e.alert ? button('#'+e.alert,()=>openCase(e.alert)) : null]),
    'No recorded analyst actions in this stream.')
}
function setPause(value) {
  paused = value
  $('pause').textContent = value ? 'Resume' : 'Pause'
  $('streamState').textContent = value ? 'Paused · resume for latest events' : 'Refreshing every 10 seconds'
}
$('pause').onclick = action(async () => {
  setPause(!paused)
  if (!paused) await search(1)
})
$('allCases').onclick = action(()=>navigate('incidents'))
$('allEvents').onclick = action(()=>navigate('stream'))
$('caseSearch').oninput = $('caseState').onchange = filterQueue
$('report').onclick = action(async () => {
  await downloadReport('json')
})
for (const format of ['pdf','csv']) $(format).onclick = action(() => downloadReport(format))
async function downloadReport(format) {
  const id = selected
  const source = $('source').value
  const data = await api('incidents/' + id + '/report' + (format === 'json' ? '' : '?format='+format),'POST')
  const file = format !== 'json' ? data : new Blob([JSON.stringify(data,null,2)],{type:'application/json'})
  downloadFile(file,'sentinel-' + (source === '1' ? 'simulation' : 'live') + '-' + id + '.' + format)
}
function downloadFile(file,name) {
  const link = node('a','')
  link.href = URL.createObjectURL(file)
  link.download = name
  link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href),30000)
}
