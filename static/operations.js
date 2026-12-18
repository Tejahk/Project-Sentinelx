function timing(data) {
  const {mttd, mttr, detected, resolved, trend} = data.metrics
  $('arrivals').replaceChildren(spark(trend.map(t=>t.count),'incidents24',trend))
  const duration = n => n == null ? '—' : n < 60 ? n+'s' : n < 3600 ? (n/60).toFixed(1)+'m' : (n/3600).toFixed(1)+'h'
  const breached = data.alerts.filter(a=>a.sla==='Breached' && a.status!=='Resolved')
  $('timing').replaceChildren(node('b','MTTD  '+duration(mttd)),node('small',detected+' detections'),
    node('b','MTTR  '+duration(mttr)),node('small',resolved+' resolutions'),
    node('span',breached.length+' overdue',breached.length?'High':''))
  if (breached.length) $('timing').append(button('Review oldest',()=>openCase(breached.at(-1).id)))
}

function timeline(item) {
  const filter = node('select','')
  filter.setAttribute('aria-label','Timeline filter')
  for (const title of ['All entries','Evidence','Notes','Actions']) filter.add(new Option(title,title))
  const list = node('div','')
  let direction = -1
  const sort = button('Newest first',async () => {
    direction *= -1
    sort.textContent = direction === 1 ? 'Oldest first' : 'Newest first'
    draw()
  })
  function draw() {
    const entries = [...item.evidence,...item.notes,...item.actions]
      .filter(e=>!filter.selectedIndex || filter.value===(e.action?'Actions':e.body?'Notes':'Evidence'))
      .sort((a,b)=>direction*(a.ts-b.ts))
    list.replaceChildren(...entries.map(e => e.kind ? evidenceRow(e) :
      node('p', stamp(e.ts)+' · '+(e.body || e.actor+' · '+e.action))))
    if (!entries.length) list.append(node('small','No entries match this filter.'))
  }
  filter.onchange = draw
  const controls = node('div','','controls')
  controls.append(filter,sort)
  $('notes').replaceChildren(node('h3','Evidence & activity'),controls,list)
  draw()
}

function heatmap(rules) {
  const root = $('heatmap')
  root.replaceChildren()
  const codes = new Set(rules.map(r=>r.technique).filter(Boolean))
  for (const code of codes) {
    const mapped = rules.filter(r=>r.technique===code)
    const total = mapped.reduce((n,r)=>n+r.alerts,0)
    const card = node('details','',total>4?'hot':total?'warm':'')
    card.append(node('summary',code+' · '+total+' alerts'))
    for (const r of mapped) card.append(node('p',r.name+' · '+r.alerts))
    root.append(card)
  }
}

async function services(accounts, started) {
  const state = await api(scoped('health'))
  if (started !== revision) return
  table('services',['Service','Status'],[[state.database,'Connected'],...Object.entries(state.providers),
    ['Outbound alerts',state.channels.join(' + ') || 'Disabled']])
  table('deliveries',['Channel','Status','Count'],state.deliveries.map(d=>[d.channel,d.state,d.total]),
    $('source').value==='1'?'Select Live events to view delivery history.':'No deliveries recorded.')
  $('administration').hidden = !admin
  $('testNotification').disabled = !state.channels.includes('Webhook')
  if ($('testNotification').disabled) $('testResult').textContent = 'Webhook not configured.'
  if (admin) table('accounts',['Account','Role','Sessions'],Object.entries(accounts).map(([username,level])=>
    [username,level,button('Revoke sessions',async () => {
      if (!confirm('Sign out all sessions for '+username+'?')) return
      await api(scoped('revoke'),'POST',{username})
      $('sync').textContent = 'Sessions revoked for '+username
      if ($('username').value.trim()===username) location.reload()
    })]))
}

$('testNotification').onclick = action(async () => {
  const status = $('testResult')
  status.textContent = 'Sending TEST…'
  try {
    const result = await api(scoped('notifications/test'),'POST',{})
    status.textContent = result.accepted ? 'Webhook accepted the TEST message.' : 'TEST delivery failed. Check webhook settings.'
  } catch (error) {
    status.textContent = error.message
  }
})
