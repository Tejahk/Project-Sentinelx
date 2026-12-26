// Share the existing authenticated API, case editor and scoped navigation.
const sourceNames = {windows:'Windows',linux:'Linux auth',syslog:'Syslog',apache:'Apache',
  nginx:'Nginx',json:'JSON',legacy:'Original API',lab:'Simulation lab'}
for (const id of ['graphSource','huntSource']) {
  $(id).add(new Option('All sources',''))
  for (const [key,name] of Object.entries(sourceNames)) $(id).add(new Option(name,key))
}
let graphRun = null
function clearRun() {
  graphRun=null
  $('scopeRun').hidden=true
}
$('endRun').onclick=action(async ()=>{
  clearRun()
  graph.reset()
  await refresh()
})

function panel(title, description) {
  const box=node('section','','module')
  box.append(node('h2',title),node('p',description,'hint'))
  return box
}

function badge(title, value, tone='') {
  const tile=node('div','','stat')
  tile.append(node('small',title),node('strong',String(value),tone))
  return tile
}

function stats(...tiles) {
  const strip=node('div','','stats')
  strip.append(...tiles)
  return strip
}

async function loadFeeds() {
  const started=revision
  const root=$('feeds')
  if ($('source').value!=='0') {
    root.replaceChildren(panel('Live ingestion','Select Live events to inspect authorized imports and Windows heartbeats. Simulation runs are available in the lab.'))
    return
  }
  const {feeds,devices,now}=await api(scoped('health'))
  if (started!==revision || view!=='feeds') return
  const rows=[...feeds,...devices.map(d=>({...d,source:'windows',sensor:d.hostname}))]
  const sum=key=>rows.reduce((n,r)=>n+(r[key]||0),0)
  const box=panel('Ingestion registry','Windows health uses a 90-second heartbeat. File imports show the most recent batch and cumulative counts. Skipped lines are reported by the importer.')
  const grid=node('div','')
  grid.id='feedTable'
  box.append(grid)
  const guide=panel('Connect a source','Use the Windows collector or the local log shipper. Forward only authorized, masked records over verified HTTPS.')
  const chips=node('div','','chips')
  for (const [key,label] of Object.entries(sourceNames)) {
    if (!['lab','legacy'].includes(key)) chips.append(node('span',label,'tag'))
  }
  const guides=node('div','','chips')
  for (const [title,anchor] of [['Windows collector','windows-live-telemetry'],['File shipper','connect-authorized-log-files']]) {
    const link=node('a',title+' ↗')
    link.href='https://github.com/Tejahk/Project-Sentinelx/blob/main/docs/operations.md#'+anchor
    link.target='_blank'
    link.rel='noopener noreferrer'
    guides.append(link)
  }
  guide.append(chips,guides)
  const focused=document.activeElement.dataset?.feed
  const scrollLeft=$('feedTable')?.querySelector('.scroll')?.scrollLeft || 0
  root.replaceChildren(stats(badge('Sources',rows.length),badge('Accepted',sum('accepted')),
    badge('File duplicates',sum('duplicates')),badge('Lines skipped',sum('rejected'),'Medium')),box,guide)
  table('feedTable',['Source','Sensor','Last status','Accepted','Duplicates','Skipped','Last contact'],
    rows.map(r=>{
      const hunt=button(r.sensor,async ()=>{
        $('query').reset()
        $('huntSource').value=r.source
        $('query').elements.q.value=r.sensor
        await navigate('hunt')
      })
      hunt.dataset.feed=r.source+':'+r.sensor
      const state=r.source==='windows' ? (!r.seen?'Pending':now-r.seen>90?'Offline':r.health) : 'Batch received'
      return [sourceNames[r.source],hunt,node('b',state,['ok','Batch received'].includes(state)?'':'Medium'),
        r.accepted,r.duplicates,r.rejected,r.seen?stamp(r.seen):'Never']
    }), 'No imports yet. Send a masked batch or register a Windows collector.')
  if (scrollLeft && grid.firstChild) grid.firstChild.scrollLeft=scrollLeft
  if (focused) [...grid.querySelectorAll('button')].find(b=>b.dataset.feed===focused)?.focus({preventScroll:true})
  const online=devices.filter(d=>d.seen>=now-90 && d.health==='ok').length
  $('clock').classList.toggle('degraded',!online || online!==devices.length)
  $('clock').textContent=online+' / '+devices.length+' Windows collectors healthy'
  $('sync').textContent='Updated '+stamp(now)
}

async function loadLab(selectedRun, message) {
  const root=$('lab')
  if ($('source').value!=='1') {
    root.replaceChildren(panel('Simulation only','Switch to Simulated events to review training runs. The lab never writes to the live stream.'))
    return
  }
  const {scenarios,runs}=await api(scoped('lab'))
  const library=panel('Scenario library','Synthetic records only. No commands, network probes or outbound incident notifications. Expected detections use default thresholds.')
  const cards=node('div','','scenarios')
  library.append(cards)
  for (const s of scenarios) {
    const card=node('article','','scenario')
    const title=node('h3',s.name)
    title.prepend(symbol(s.name.includes('web')?'intel':s.name.includes('PowerShell')?'endpoints':'Incident'))
    card.append(node('small',s.technique+'   ·   '+s.count+' events'),title,node('p',s.description),
      node('small','Expected · '+s.expected))
    if (role==='analyst') {
      const launch=button('Run simulation',async ()=>{
        const result=await api(scoped('lab'),'POST',{scenario:s.name})
        await loadLab(result.run,'Run recorded · '+s.name)
      })
      launch.setAttribute('aria-label','Run simulation · '+s.name)
      launch.disabled=runs.length>=25
      card.append(launch)
    }
    cards.append(card)
  }
  const history=panel('Observed results',runs.length+' / 25 active runs · '+(admin?'Reset permanently removes this run and its cases. Audit entries remain.':'Only named admins can reset runs.'))
  if (!runs.length) history.append(node('p','No simulations recorded.','empty'))
  const list=node('div','','runList')
  for (const r of runs.sort((a,b)=>Number(b.run===selectedRun)-Number(a.run===selectedRun))) {
    const s=scenarios.find(item=>item.name===r.scenario)
    const hit=r.observed.some(a=>a.rule===s.expected)
    const row=node('article','','runRow')
    const graphButton=button('ThreatGraph →',async ()=>{
      graph.reset()
      graphRun=r.run
      $('scopeRun').hidden=false
      $('scopeRun').replaceChildren(node('small',r.scenario+' · Graph and recent activity scoped to '+r.run.slice(0,8)+' · Metrics cover all simulations'),$('endRun'))
      await navigate('overview')
      $('graphCard').scrollIntoView({block:'center'})
    })
    const lines=node('div','','chips')
    for (const a of r.observed) lines.append(button('#'+a.id+' · '+a.rule,()=>openCase(a.id)))
    if (!r.observed.length) lines.append(node('small','No incidents observed. Review configured thresholds.'))
    const actions=node('div','','chips')
    actions.append(graphButton)
    row.append(node('small',stamp(r.started)+' · '+r.run.slice(0,8)+' · '+r.event_count+' events'),
      node('h3',r.scenario),node('b',hit?'Expected detection observed':'Expected detection absent',hit?'':'Medium'),lines,actions)
    if (admin) actions.append(button('Reset run',async ()=>{
      if (!confirm('Remove only simulation '+r.run.slice(0,8)+' and its cases, notes and approvals?')) return
      await api(scoped('lab/reset'),'POST',{run:r.run})
      await loadLab(null,'Run reset')
    }))
    list.append(row)
  }
  history.append(list)
  root.replaceChildren(library,history)
  $('sync').textContent=message || (role==='analyst'?'Choose a training scenario':'Read-only training history')
  if (selectedRun) history.scrollIntoView({block:'start'})
}

function control(parent,title,values,value,type='text') {
  const label=node('label',title)
  const field=node(values?'select':'input','')
  if (values) {
    for (const v of values) field.add(new Option(v,v))
  } else {
    field.type=type
    field.required=true
    field.maxLength=80
  }
  field.value=value
  label.append(field)
  parent.append(label)
  return field
}

async function loadBuilder(selectedName, message='') {
  const meta=await api(scoped('builder'))
  const root=$('builder')
  const canEdit=role==='analyst' && (!named || admin)
  const library=panel('Custom rules',meta.rules.length+' / 20 definitions in this stream')
  const editor=panel('Rule definition','Use an allowlisted condition in each group. Missing fields never match. Changes apply to future events.')
  const layout=node('div','','studio')
  layout.append(library,editor)
  root.replaceChildren(layout)
  const blank=()=>({field:'kind',op:'is',value:'failure'})
  const group=()=>({mode:'AND',items:[blank()]})
  const fresh=()=>({name:'',enabled:true,key:'account',seconds:300,threshold:3,risk:70,severity:'High',
    technique:'T1110',groups:{mode:'AND',items:[group()]}})
  const active=meta.rules.find(r=>r.rule.name===selectedName)
  if (role==='analyst') {
    const add=button('+ New draft',()=>loadBuilder(''))
    add.className='outline'
    library.append(add)
  }
  for (const {rule,version} of meta.rules) {
    const item=button(rule.name,()=>loadBuilder(rule.name))
    item.className='rulePick'+(selectedName===rule.name?' active':'')
    item.append(node('small','v'+version+' · '+rule.severity+' · '+(rule.enabled?'Enabled':'Disabled')))
    library.append(item)
  }
  if (!active && role!=='analyst') {
    editor.replaceChildren(node('p',meta.rules.length?'Select a rule to inspect its definition and history.':'No custom rules in this stream.'))
    return
  }
  const preview=node('div','','preview')
  const versions=node('div','','versions')
  const transfer=node('details','')
  const json=node('textarea','')
  json.setAttribute('aria-label','Rule JSON')
  json.maxLength=7000
  json.rows=8
  transfer.append(node('summary','JSON import and export'),json)
  const form=node('form','')
  editor.append(form,preview,transfer,versions)
  function draw(spec) {
    form.replaceChildren()
    preview.replaceChildren()
    const heading=node('div','','ruleFields')
    const name=control(heading,'Rule name',null,spec.name)
    name.maxLength=40
    name.pattern='[A-Za-z0-9][A-Za-z0-9 _.\\-]{0,39}'
    name.readOnly=!!active
    name.placeholder='Name this detection'
    name.title='Start with a letter or digit. Use letters, digits, spaces, dots, underscores or hyphens.'
    const enabled=control(heading,'State',['Enabled','Disabled'],spec.enabled?'Enabled':'Disabled')
    const mode=control(heading,'Combine groups',['AND','OR'],spec.groups.mode)
    form.append(heading)
    const groups=node('div','')
    const addGroup=button('+ Add group',()=>{spec.groups.items.push(group()); draw(spec)})
    addGroup.disabled=spec.groups.items.length>=4
    form.append(groups,addGroup)
    for (const [i,g] of spec.groups.items.entries()) {
      const section=node('fieldset','')
      section.append(node('legend','Group '+(i+1)))
      const tools=node('div','','groupTools')
      const join=control(tools,'Match conditions',['AND','OR'],g.mode)
      join.oninput=()=>{g.mode=join.value}
      if (spec.groups.items.length>1) tools.append(button('Remove group',()=>{spec.groups.items.splice(i,1);draw(spec)}))
      section.append(tools)
      for (const [j,c] of g.items.entries()) {
        const row=node('div','','condition')
        const field=control(row,'Field',Object.keys(meta.operators),c.field)
        const op=control(row,'Operator',meta.operators[c.field],c.op)
        const numeric=['event_id','port','http_status'].includes(c.field)
        const input=control(row,'Value',meta.options[c.field],c.value,numeric?'number':'text')
        if (numeric) {
          input.min=c.field==='http_status'?100:1
          input.max=c.field==='http_status'?599:65535
        }
        field.onchange=()=>{
          c.field=field.value
          c.op='is'
          c.value=meta.options[c.field]?.[0] ?? ''
          draw(spec)
        }
        op.oninput=()=>{c.op=op.value}
        input.oninput=()=>{c.value=numeric?input.valueAsNumber:input.value}
        const remove=button('Remove',()=>{g.items.splice(j,1);draw(spec)})
        remove.disabled=g.items.length===1
        row.append(remove)
        section.append(row)
      }
      const add=button('+ Condition',()=>{g.items.push(blank());draw(spec)})
      add.disabled=g.items.length>=4
      section.append(add)
      groups.append(section)
    }
    const settings=node('div','','ruleFields')
    const key=control(settings,'Correlate by',meta.keys,spec.key)
    function number(label,value,max) {
      const field=control(settings,label,null,value,'number')
      field.min=1
      field.max=max
      return field
    }
    const threshold=number('Threshold (1–50)',spec.threshold,50)
    const seconds=number('Window (seconds)',spec.seconds,86400)
    const severity=control(settings,'Severity',['Medium','High'],spec.severity)
    const risk=number('Risk score (1–100)',spec.risk,100)
    const technique=control(settings,'MITRE ATT&CK',meta.techniques,spec.technique)
    // Keep text edits when an adjacent condition is added or removed.
    function sync() {
      Object.assign(spec,{name:name.value,enabled:enabled.value==='Enabled',key:key.value,
        threshold:threshold.valueAsNumber,seconds:seconds.valueAsNumber,severity:severity.value,
        risk:risk.valueAsNumber,technique:technique.value})
      spec.groups.mode=mode.value
      json.value=JSON.stringify(spec,null,2)
      preview.replaceChildren()
    }
    form.oninput=sync
    const commands=node('div','','chips')
    form.append(node('h3','Correlation and scoring'),settings,commands)
    async function validate() {
      if (!form.reportValidity()) return null
      return api(scoped('builder/preview'),'POST',spec)
    }
    if (role==='analyst') commands.append(button('Preview matches',async ()=>{
      const outcome=await validate()
      if (!outcome) return
      preview.replaceChildren(node('b',outcome.matches+' threshold hits · '+outcome.scanned+' recent events checked'),
        node('p',outcome.reason),node('small',outcome.matches?'Latest matching window':'No matching window in this sample.'),
        ...outcome.evidence.map(evidenceRow))
      preview.scrollIntoView({block:'nearest'})
    }))
    if (canEdit) {
      const save=node('button',active?'Save revision':'Create rule','primary')
      commands.prepend(save)
    } else {
      commands.append(node('small',role==='analyst'?'Admin required to save changes.':'Read only'))
      if (role!=='analyst') for (const c of form.querySelectorAll('input,select,button')) c.disabled=true
    }
    form.onsubmit=action(async ()=>{
      if (!canEdit) return
      const result=await api(scoped('builder'),'PATCH',{rule:spec,version:active?.version || 0})
      await loadBuilder(spec.name,'Saved '+spec.name+' · v'+result.version)
    })
    transfer.replaceChildren(node('summary','JSON import and export'),
      node('small','Form edits replace the JSON below. Validate imported JSON before saving the draft.'),json)
    json.readOnly=role!=='analyst'
    json.value=JSON.stringify(spec,null,2)
    if (role==='analyst') transfer.append(button('Validate and load JSON',async ()=>{
      let candidate
      try { candidate=JSON.parse(json.value) } catch { throw Error('Invalid JSON. Check the rule definition.') }
      const result=await api(scoped('builder/preview'),'POST',candidate)
      if (active && result.rule.name!==active.rule.name) throw Error('Choose New draft to import a different rule name.')
      draw(result.rule)
      $('sync').textContent='Validated draft · review before saving'
    }))
    transfer.append(button('Export JSON',async ()=>{
      if (role==='analyst' && !(await validate())) return
      json.value=JSON.stringify(spec,null,2)
      const link=node('a','')
      link.href=URL.createObjectURL(new Blob([json.value],{type:'application/json'}))
      link.download='sentinel-rule.json'
      link.click()
      setTimeout(()=>URL.revokeObjectURL(link.href),1000)
    }))
  }
  draw(active?structuredClone(active.rule):fresh())
  if (active) {
    const data=await api(scoped('builder')+'&name='+encodeURIComponent(active.rule.name))
    versions.append(node('h3','Version history · latest 100'))
    for (const v of data.history) {
      const item=node('details','')
      item.append(node('summary','v'+v.version+' · '+stamp(v.changed)+' · '+v.actor),
        node('pre',JSON.stringify(v.rule,null,2)))
      if (canEdit) item.append(button('Load as draft',()=>draw(structuredClone(v.rule))))
      versions.append(item)
    }
  }
  $('sync').textContent=message || 'Preview uses the latest 500 events by event time.'
}
