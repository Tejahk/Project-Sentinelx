function resetResponse() {
  for (const id of ['brief','briefCase','runCase','reputation','runs','noticeList']) $(id).replaceChildren()
  $('lookupForm').reset()
  $('notices').hidden = true
  $('withAI').checked = false
}

function notifications(alerts) {
  const pending = alerts.filter(a => a.notification)
  $('notices').hidden = !pending.length
  $('noticeTitle').textContent = pending.length + ' high-severity notifications · unacknowledged'
  $('noticeList').replaceChildren(...pending.map(a => {
    const row = node('div','','bar')
    row.append(button('#' + a.id + ' · ' + a.rule, () => openCase(a.id)), node('small',stamp(a.notification)))
    if (role === 'analyst') row.append(button('Acknowledge', async () => {
      await api(scoped('notifications/' + a.id),'PATCH',{})
      await refresh()
    }))
    return row
  }))
}

async function loadResponse() {
  const analyst = role === 'analyst'
  const form = {copilot:'briefForm', intel:'lookupForm', soar:'planForm'}[view]
  $(form).hidden = true
  const output = $({copilot:'brief', intel:'reputation', soar:'runs'}[view])
  output.textContent = analyst ? '' : 'Analyst authorization required.'
  if (view === 'intel') {
    $('lookupForm').hidden = !analyst
    if (analyst) output.textContent = 'VirusTotal and AbuseIPDB · Results cached for 15 minutes.'
    return
  }
  if (analyst) {
    const data = await api(scoped('dashboard'))
    const select = $(view === 'copilot' ? 'briefCase' : 'runCase')
    const cases = data.alerts.filter(a => view === 'copilot' || a.status !== 'Resolved')
    select.replaceChildren(...cases.map(a => new Option('#' + a.id + ' · ' + a.rule, a.id)))
    if (cases.some(a => a.id === selected)) select.value = selected
    $(form).hidden = !cases.length
    if (!cases.length) $('sync').textContent = 'No eligible incidents in this stream.'
  }
  if (view !== 'soar') return
  const data = await api(scoped('playbooks'))
  $('playbook').replaceChildren(...Object.entries(data.books).map(([key,title]) => new Option(title,key)))
  output.replaceChildren()
  if (!data.runs.length) output.textContent = 'No dry runs yet.'
  for (const run of data.runs) {
    const card = node('div','','run')
    card.append(node('b','Run #' + run.id + ' · ' + run.state),
      node('p',run.preview), node('small',stamp(run.created) + (run.finished ? ' → ' + stamp(run.finished) : '')))
    const buttons = node('div','','bar')
    buttons.append(button('Incident #' + run.alert, () => openCase(run.alert)))
    if (analyst && run.state === 'Pending') {
      for (const decision of ['approve','cancel']) {
        buttons.append(button(decision === 'approve' ? 'Approve and execute' : 'Cancel run', async () => {
          if (decision === 'approve' && !confirm('Apply this preview to incident #' + run.alert + '?')) return
          try { await api(scoped('playbooks'),'POST',{run:run.id,decision}) }
          finally { await loadResponse() }
        }))
      }
    }
    card.append(buttons)
    output.append(card)
  }
}

$('planForm').onsubmit = action(async () => {
  await api(scoped('playbooks'),'POST',{alert:Number($('runCase').value),playbook:$('playbook').value})
  await loadResponse()
})
$('briefCase').onchange = () => $('brief').replaceChildren()
$('briefForm').onsubmit = action(async () => {
  const id = Number($('briefCase').value)
  const root = $('brief')
  root.replaceChildren()
  const data = await api(scoped('copilot'),'POST',{alert:id,ai:$('withAI').checked})
  showBrief(root, id, data)
})

function showBrief(root, id, data) {
  const g = data.guidance
  root.append(node('b','#'+id+' · '+data.rule), node('p',data.reason),
    node('p',data.summary), node('small','Peak risk ' + (data.risk ?? 'unscored') + ' · ' +
      (data.technique || 'No technique mapped')),node('h3','Recommended checks · local rules (non-AI)'),
    node('p',data.mitigation))
  if (g.status === 'Available') root.append(node('h3',g.provider + ' guidance · verify independently'),
    node('p',g.result),node('small',(g.cached ? 'Cached · ' : '') + stamp(g.checked)))
  else root.append(node('small','Non-AI analysis · ' + (g.provider ? g.provider + ' · ' : '') + g.status))
  root.append(node('h3','Supporting events · latest ' + data.citations.length + ' of ' + data.count))
  for (const e of data.citations) root.append(node('p','#'+e.id+' · '+e.kind+' · '+stamp(e.ts)))
  if (root.closest('#caseAI') == null) root.append(button('Review evidence',()=>openCase(id)))
}

$('publicIP').oninput = () => {
  $('consent').checked = false
  $('reputation').replaceChildren()
}
$('lookupForm').onsubmit = action(async () => {
  const output = $('reputation')
  output.replaceChildren()
  const ip = $('publicIP').value.trim()
  const consent = $('consent').checked
  $('consent').checked = false
  const data = await api(scoped('intel'),'POST',{ip,public:consent})
  for (const [name,info] of Object.entries(data)) {
    const box = node('div','','run')
    box.append(node('b',name + ' · ' + info.status))
    if (info.checked) box.append(node('small',(info.cached ? ' · Cached · ' : ' · ') + stamp(info.checked)))
    for (const [key,value] of Object.entries(info.result || {})) box.append(node('p',key+' · '+value))
    output.append(box)
  }
})
