const tabs = document.querySelectorAll('#pages [data-page]')
let view = 'overview', page = 1, current = {}
const scoped = path => path + '?simulated=' + $('source').value
const button = (label, fn) => {
  const b = node('button', label)
  b.type = 'button'
  b.onclick = action(fn)
  return b
}

function evidenceRow(e) {
  const line = node('details', '')
  const summary = node('summary','')
  summary.append(node('span',stamp(e.ts)), node('small','#' + e.id),
    node('span',[e.event_id,e.kind].filter(Boolean).join(' '),e.kind === 'failure' ? 'High' : ''),
    node('span',e.hostname || e.ip))
  line.append(summary)
  line.append(node('p', [e.simulated ? 'Simulated' : 'Live', e.hostname ? 'Masked source' : 'Source',
    e.ip, e.account || 'Port ' + e.port].join(' · ')))
  if (e.hostname) line.append(node('p', (e.event_id === 4104 ? 'PowerShell ' : 'Security ') + e.event_id + ' · Record ' + e.record_id +
    ([4624,4625].includes(e.event_id) ? ' · Logon type ' + e.logon_type : '') + ' · ' + e.occurred + ' · Received ' + stamp(e.received)))
  for (const id of e.alerts || []) {
    line.append(button('Investigate #' + id, async () => {
      await openCase(id)
    }))
  }
  return line
}

function renderTimeline(item) {
  if (item.risk) $('detail').append(node('small', 'Peak risk ' + item.risk + '/100 · ' +
    item.hits + ' matches · ' + (item.technique || 'Local indicator')))
  const entries = [...item.evidence, ...item.notes].sort((a, b) => b.ts - a.ts)
  $('notes').replaceChildren(node('h3', 'Investigation timeline'), ...entries.map(entry =>
    entry.body ? node('p', stamp(entry.ts) + ' — ' + entry.body) : evidenceRow(entry)))
}

async function change(section, body) {
  await api(scoped('catalog/' + section), 'PATCH', body)
  await loadCatalog()
}

function ruleForm(rule) {
  const form = node('form', '', 'controls')
  const info = node('span', '')
  info.append(node('b', rule.name), node('br',''), node('small', rule.description + ' · Base ' + rule.weight))
  form.append(info)
  for (const [key, title, min, max] of [['threshold','Threshold',2,100], ['seconds','Window (seconds)',1,86400]]) {
    const label = node('label', title)
    const input = node('input', '')
    Object.assign(input, {type:'number', name:key, required:true, min, max, value:rule[key], disabled:role !== 'analyst'})
    label.append(input)
    form.append(label)
  }
  if (role === 'analyst') form.append(node('button','Apply'))
  form.onsubmit = action(() => change('rules', {name:rule.name,
    threshold:form.elements.threshold.valueAsNumber, seconds:form.elements.seconds.valueAsNumber}))
  return form
}

function renderAttack(rules) {
  $('techniques').replaceChildren()
  for (const [code, name] of [['T1110','Brute Force'], ['T1046','Network Service Discovery'], ['T1078','Valid Accounts'], ['T1059.001','PowerShell']]) {
    const mapped = rules.filter(r => r.technique === code)
    if (!mapped.length) continue
    const link = node('a', code + ' · ' + name)
    link.href = 'https://attack.mitre.org/techniques/' + code.replace('.', '/') + '/'
    link.target = '_blank'
    link.rel = 'noopener noreferrer'
    $('techniques').append(link)
    for (const r of mapped) $('techniques').append(node('p', r.name + ' · ' + r.alerts + ' alerts'))
  }
}

async function loadCatalog() {
  const data = await api(scoped('catalog'))
  $('ruleList').replaceChildren(...data.rules.map(ruleForm))
  renderAttack(data.rules)
  $('save').hidden = $('indicator').hidden = role !== 'analyst'
  $('saved').replaceChildren()
  for (const s of data.searches) {
    const group = node('div','')
    group.append(button(s.name, async () => {
      $('query').reset()
      for (const [key, value] of Object.entries(s.filters)) {
        const field = $('query').elements[key]
        if (key === 'ioc') field.checked = value
        else if (key === 'start' || key === 'end') {
          const date = new Date(value * 1000)
          field.value = new Date(date - date.getTimezoneOffset()*60000).toISOString().slice(0,16)
        } else field.value = value
      }
      await search(1, s.filters)
    }))
    if (role === 'analyst') group.append(button('Remove', () => change('searches',{remove:s.id})))
    $('saved').append(group)
  }
  $('iocList').textContent = data.indicators.length ? '' : 'No indicators in this stream.'
  for (const i of data.indicators) {
    const row = node('div', i.field + ' · ' + i.value, 'row')
    if (role === 'analyst') row.append(button('Remove', async () => {
      await change('indicators',{remove:i.id})
      await search(1)
    }))
    $('iocList').append(row)
  }
}

function criteria() {
  const filter = {}
  for (const [k,v] of new FormData($('query'))) {
    if (!v) continue
    if (k === 'start' || k === 'end') filter[k] = new Date(v).getTime()/1000 + (k === 'end' ? 59 : 0)
    else if (k === 'ioc') filter[k] = true
    else filter[k] = k === 'event_id' ? Number(v) : v.trim()
  }
  return filter
}

async function search(target, filters = current, background = false) {
  const started = revision
  const result = await api(scoped('hunt'), 'POST', {filters, page:target})
  if (started !== revision) return
  if (view === 'stream') {
    if (target > 1) setPause(true)
    $('sync').textContent = 'Updated ' + new Date().toLocaleTimeString()
  }
  page = target
  current = filters
  $('pageNumber').textContent = 'Events · Page ' + page
  $('prev').disabled = page === 1
  $('next').disabled = !result.more
  const expanded = new Set([...document.querySelectorAll('#results details[open]')].map(d => d.dataset.id))
  $('results').replaceChildren(...result.events.map(e => {
    const row = evidenceRow(e)
    row.dataset.id = e.id
    row.open = background && expanded.has(String(e.id))
    return row
  }))
  if (!result.events.length) $('results').textContent = 'No matching events.'
}

async function navigate(target) {
  view = target
  $('sync').textContent = ''
  if (matchMedia('(max-width: 760px)').matches) collapse(true)
  for (const tab of tabs) {
    const active = tab.dataset.page === view
    $(tab.dataset.page).hidden = !active
    tab.classList.toggle('active', active)
    if (active) $('heading').textContent = tab.getAttribute('aria-label')
  }
  $('demo').hidden = true
  if (['overview','incidents','endpoints'].includes(view)) return refresh()
  if (['copilot','intel','soar'].includes(view)) return loadResponse()
  if (view === 'audit') return loadAudit()
  if (view === 'stream') {
    $('hunt').hidden = false
    $('save').hidden = $('saved').hidden = true
    setPause(false)
    return search(1, criteria())
  }
  $('saved').hidden = false
  await loadCatalog()
  if (view === 'hunt') await search(1, criteria())
}

for (const tab of tabs) tab.onclick = action(() => navigate(tab.dataset.page))
$('refresh').onclick = action(() => navigate(view))
$('source').onchange = action(async () => {
  resetResponse()
  selected = null
  queue = []
  clearCase()
  for (const id of ['events','alerts','health','queue','history','severity','trend','metrics']) $(id).replaceChildren()
  $('caseSearch').value = $('caseState').value = ''
  current = {}
  for (const id of ['query','save','indicator','edit']) $(id).reset()
  for (const id of ['results','saved','iocList','ruleList','techniques']) $(id).replaceChildren()
  await navigate(view)
})
$('query').querySelector('[type=reset]').onclick = action(async () => {
  $('query').reset()
  await search(1, {})
})
$('query').onsubmit = action(() => search(1, criteria()))
$('prev').onclick = action(() => search(page-1))
$('next').onclick = action(() => search(page+1))
$('save').onsubmit = action(async () => {
  await change('searches', {name:$('searchName').value.trim(), filters:criteria()})
  $('save').reset()
})
$('indicator').onsubmit = action(async () => {
  await change('indicators', {field:$('field').value, value:$('value').value})
  $('indicator').reset()
  await search(1)
})
