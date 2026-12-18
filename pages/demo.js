'use strict'
// Shared visual vocabulary with the production console. No runtime imports.
const icons = {
  quality:'M3 3v18h18 M7 17v-5 M12 17V7 M17 17v-8',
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
const pages = {
  overview:'Command center', quality:'Detection quality', stream:'Event stream', incidents:'Incidents',
  attack:'MITRE ATT&CK', lab:'Simulation lab', rules:'Rule preview', soar:'SOAR'
}
const scenarios = [
  ['Brute force','T1110','Credential Access','Failed sign-in',5,'High',
    'Five failed sign-ins from one source.','Look for a subsequent success and confirm whether a service has stale credentials.'],
  ['Password spraying','T1110.003','Credential Access','Failed sign-in',3,'High',
    'One source failed against three accounts.','Compare the targets with service accounts and check for a successful sign-in from this source.'],
  ['Unusual login','T1078','Defense Evasion','Successful sign-in',2,'Medium',
    'One account signed in from two sources.','Verify travel and VPN use with the account owner before escalating.'],
  ['PowerShell activity','T1059.001','Execution','PowerShell start',4,'Medium',
    'Four PowerShell starts on one endpoint.','Check the initiating user and scheduled maintenance. Process counts alone cannot establish intent.'],
  ['Privilege warnings','T1548.003','Privilege Escalation','Sudo warning',2,'Medium',
    'Two authorization warnings on a Linux host.','Compare the timing with approved administrative changes.'],
  ['Suspicious web requests','T1190','Initial Access','HTTP 403',3,'High',
    'Three denied requests from one source.','Review adjacent response codes. The denials alone do not demonstrate successful exploitation.'],
  ['Port scan indicators','T1046','Discovery','Port observation',5,'Medium',
    'Five distinct service ports observed from one source.','Check the source against approved inventory jobs and review the service owner.']
].map(([name,technique,tactic,kind,count,severity,reason,advice]) =>
  ({name,technique,tactic,kind,count,severity,reason,advice}))

const main = document.querySelector('main')
const byId = id => document.getElementById(id)
const icon = name => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[name]}"/></svg>`
const btn = (action,label,cls='') => `<button type="button" data-action="${action}" class="${cls}">${label}</button>`
const choices = (values,current) => values.map(v=>`<option ${current===v?'selected':''}>${v}</option>`).join('')
const time = seconds => new Date(seconds*1000).toISOString().slice(11,19)
const escapeText = value => value.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const badge = c => `<span class="badge ${c.severity}">${c.severity}</span>`
const active = c => c.status!=='Resolved'
const events = () => cases.flatMap(c=>c.events)
let cases, current, clock, view, focusNode, filter, query, rule, zoom, timer

function addRun(index) {
  const spec=scenarios[index], id=cases.length+1
  const host=['WS-07','ID-02','VPN-03','WS-12','LINUX-01','WEB-02','EDGE-01'][index]
  const firstId=events().length+1
  const rows=Array.from({length:spec.count},(_,i)=>({
    id:firstId+i, run:id, at:clock+i*14, host,
    ip:'192.0.2.'+(index===2?40+i:10+id),
    account:index>4?'—':index===1?['river','quinn','sage'][i]:'analyst-'+(id+10),
    kind:spec.kind, port:index===6?[22,80,443,8080,8443][i]:null
  }))
  clock=rows.at(-1).at
  current={...spec,id,events:rows,status:'Open',owner:'Unassigned',pending:false,
           log:[[clock,'Detected · '+spec.technique]]}
  cases.unshift(current)
}
function reset() {
  revision=0
  cases=[]
  clock=9*3600
  for (const index of [4,6,3,5,2,1,0]) {
    clock+=360
    addRun(index)
  }
  rule={kind:'Failed sign-in',key:'account',limit:4,window:60}
  navigate('overview')
}
function message(text) {
  clearTimeout(timer)
  byId('notice').textContent=text
  timer=setTimeout(()=>byId('notice').textContent='',3500)
}
function navigate(page) {
  byId('notice').textContent=''
  view=page
  focusNode='incident'
  zoom=1
  filter='All events'
  query=''
  document.querySelector('nav').innerHTML=Object.entries(pages).map(([key,title])=>
    btn('go:'+key,icon(key)+title,key===page?'selected':'')).join('')+
    '<a href="./sample.pdf" title="Download a fixed sample from a separate simulated investigation" download="Sentinel-X-sample.pdf">'+icon('audit')+'Sample PDF ↓</a>'
  document.querySelector('nav .selected').setAttribute('aria-current','page')
  render()
  window.scrollTo(0,0)
  main.focus({preventScroll:true})
}
function render() {
  const draw={overview,stream,incidents,attack,lab,rules,soar,quality}
  main.innerHTML=`<div class="bar"><h1>${pages[view]}</h1><small>Synthetic events · ${time(clock)} UTC</small></div>`+draw[view]()
  if(view==='overview') graph()
  if(view==='stream') showEvents()
}

function metrics() {
  const open=cases.filter(active), high=open.filter(c=>c.severity==='High').length
  return '<div class="stats">'+[
    ['stream','Events',events().length],['incidents','Active incidents',open.length],
    ['attack','High severity · active',high],['audit','Resolved',cases.length-open.length]
  ].map(([key,name,n])=>`<section>${icon(key)}${name}<strong>${n}</strong></section>`).join('')+'</div>'
}
function overview() {
  const all=events()
  const bins=Array(12).fill(0)
  for (const e of all) {
    const age=Math.floor((clock-e.at)/300)
    if(age<12) bins[11-age]++
  }
  const high=cases.filter(c=>c.severity==='High').length
  return metrics()+`<div class="guide"><span>Select a node to trace its evidence or try a new scenario.</span>
    ${btn('go:lab','Run a simulation →')}</div><div class="split">
    <section><div class="bar"><h2>${icon('soar')}ThreatGraph</h2>
      <select id="scope" aria-label="Graph incident">${caseOptions()}</select></div>
      <div id="graph"></div>
      <div class="legend"><span>Source</span><span>Account</span><span>Endpoint</span><span>Event</span>
      <div>${btn('out','−')}${btn('fit','Fit')}${btn('in','+')}</div></div>
    </section>
    <section id="inspect"></section></div>
    <div class="bottom">
    <section><div class="bar"><h2>Event volume</h2><small>Last hour · 5 min</small></div>
    <svg class="chart" viewBox="0 0 360 90" role="img" aria-label="Event counts in five minute bins: ${bins.join(', ')}">
    ${bins.map((n,i)=>{
      const h=68*n/Math.max(1,...bins)
      return `<rect x="${i*30+5}" y="${87-h}" width="20" height="${h||1}" rx="3"/><text x="${i*30+15}" y="${81-h}">${n||''}</text>`
    }).join('')}</svg></section>
    <section><h2>Incident severity</h2><div class="ring">
    <svg viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="40"/>
    <circle cx="50" cy="50" r="40" pathLength="100" stroke-dasharray="${100*high/cases.length} 100"/>
    <text x="50" y="57">${cases.length}</text></svg>
    <div><p class="High">High · ${high}</p><p class="Medium">Medium · ${cases.length-high}</p></div></div></section>
    <section><div class="bar"><h2>Recent cases</h2>${btn('go:incidents','View all')}</div>
    ${cases.slice(0,3).map(caseButton).join('')}</section></div>`
}
function caseOptions() {
  return cases.map(c=>`<option value="${c.id}" ${c===current?'selected':''}>#${c.id} · ${c.name}</option>`).join('')
}
function caseButton(c) {
  return btn('case:'+c.id,`<span>#${c.id} · ${c.name}</span> ${badge(c)}`,'row')
}
function evidence(e) {
  return `<div class="record"><b>#${e.id} · ${e.kind}${e.port?' · '+e.port:''}</b>
    <small>${time(e.at)} · ${e.host} · ${e.ip} · ${e.account}</small></div>`
}
// The case, each field value and every event carry the rows they represent.
// Only rows shared with an event can produce an edge.
function graph() {
  const c=current, rows=c.events
  const nodes=[{id:'incident',label:'#'+c.id+' '+c.name,x:320,y:169,type:c.severity,shape:'attack',rows}]
  const fields=[['ip','source','intel'],['account','account','audit'],['host','host','endpoints']]
  const positions=[[82,95],[558,95],[320,332]]
  const edges=[]
  fields.forEach(([field,type,shape],i)=>{
    const values=[...new Set(rows.map(e=>e[field]))].filter(v=>v!=='—')
    values.forEach((label,j)=>{
      const [x,y]=positions[i]
      nodes.push({id:field+j,label,x,y:y+j*94,type,shape,rows:rows.filter(e=>e[field]===label)})
    })
  })
  rows.forEach((e,i)=>{
    const [x,y]=[[205,90],[435,90],[205,248],[435,248],[320,40]][i]
    const event={id:'event'+e.id,x,y,type:'event',label:'E'+e.id,shape:'stream',rows:[e]}
    for(const n of nodes.filter(n=>n.type!=='event' && n.rows.includes(e))) edges.push([event,n])
    nodes.push(event)
  })
  const selected=nodes.find(n=>n.id===focusNode)
  // Center the selection where possible without panning beyond the graph.
  const center=(value,half)=>Math.max(half/zoom,Math.min(value,2*half-half/zoom))
  const dx=-center(selected.x,320)
  const dy=-center(selected.y,195)
  byId('graph').innerHTML=`<svg viewBox="0 0 640 390" aria-label="Select an evidence node">
    <g transform="translate(320 195) scale(${zoom}) translate(${dx} ${dy})">
    ${edges.map(([a,b])=>`<line class="${[a,b].includes(selected)?'lit':''}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>`).join('')}
    ${nodes.map(n=>{
      const r=n===nodes[0]?30:n.type==='event'?14:21
      return `<g transform="translate(${n.x} ${n.y})" tabindex="0" role="button" data-action="node:${n.id}"
        aria-label="${n.label}" class="vertex ${n.type} ${n===selected?'chosen':''}">
        <circle r="${r+7}" class="halo"/><circle r="${r}"/>
        <path transform="translate(-10 -10) scale(.83)" d="${icons[n.shape]}"/>
        <text y="${r+19}">${n.label}</text></g>`
    }).join('')}</g></svg>`
  byId('inspect').innerHTML=`<div class="bar"><h2>Investigation</h2>${badge(c)}</div>
    <small>${c.technique} · ${c.status}</small><h3>${selected.label}</h3>
    <p>${selected===nodes[0]?c.reason:'Linked to #'+c.id+' · '+c.name}</p>
    ${btn('case:'+c.id,'Open investigation →','primary wide')}
    ${advice()}<h4>Linked evidence · ${selected.rows.length}</h4>${selected.rows.map(evidence).join('')}`
  byId('inspect').scrollTop=0
  for(const [key,label] of [['in','Zoom in'],['out','Zoom out'],['fit','Fit graph']]) {
    const el=main.querySelector('[data-action="'+key+'"]')
    el.setAttribute('aria-label',label)
    el.disabled=key==='in' && zoom>=2 || key==='out' && zoom<=1
  }
}
function advice() {
  return `<aside><b>${icon('copilot')} AI guidance · Pre-generated</b><p>${current.advice}</p><small>Example only · No live AI</small></aside>`
}

function stream() {
  return `<section><div class="bar"><input id="query" type="search" maxlength="64" aria-label="Search events" placeholder="Search host, IP, account…">
    <select aria-label="Filter event type" id="filter">${choices(['All events',...new Set(events().map(e=>e.kind))],filter)}</select></div>
    <div id="results"></div></section>`
}
function showEvents() {
  const matches=events().sort((a,b)=>b.at-a.at).filter(e=>
    (filter==='All events'||e.kind===filter) && Object.values(e).join(' ').toLowerCase().includes(query))
  byId('results').innerHTML=`<p>${matches.length} events · newest first</p>`+
    (matches.map(e=>`<div class="bar">${evidence(e)}${btn('case:'+e.run,'Case #'+e.run+' →')}</div>`).join('')||'No matches. Change the search or filter.')
}
function history(c) {
  return '<h4>Case history · UTC</h4>'+c.log.map(([ts,text])=>
    `<div class="step"><small>${time(ts)}</small> ${escapeText(text)}</div>`).join('')
}
function incidents() {
  const c=current
  return `<div class="split"><section><div class="bar"><h2>Case queue</h2>
    <select id="scope" aria-label="Select case">${caseOptions()}</select></div>
    <div class="bar"><h3>#${c.id} · ${c.name}</h3>${badge(c)}</div>
    <small>${c.technique} · ${c.status} · ${c.owner}</small><p>${c.reason}</p>
    <div class="actions">${btn('go:overview','Show in graph')}${btn('go:soar','SOAR playbook →')}</div>
    ${advice()}<h4>Evidence · ${c.events.length}</h4>${c.events.map(evidence).join('')}</section>
    <section><h2>Manage incident</h2><label>Assign to<select id="owner">${choices(['Unassigned','Reviewer','SOC lead'],c.owner)}</select></label>
    <label>Status<select id="status">${choices(['Open','Investigating','Resolved'],c.status)}</select></label>
    <label>Investigation note<textarea maxlength="300" id="note" placeholder="Use synthetic details only"></textarea></label>
    ${btn('save','Save update','primary wide')}
    <p><small>Resolution requires a note. Updates invalidate pending approvals.</small></p>
    ${history(c)}</section></div>`
}
function soar() {
  const c=current
  return `<div class="split"><section><div class="bar"><h2>Response playbook</h2>
    <select id="scope" aria-label="SOAR case">${caseOptions()}</select></div>
    <h3>Investigate #${c.id} · ${c.name}</h3><p>${c.status} · ${c.owner}</p>
    <p>Assign to Reviewer, set Investigating and append a triage note. This affects only this tab. No endpoint commands.</p>
    ${!active(c)?'<p>Closed case. Select another incident to try triage.</p>':
      c.pending?`<aside><b>Awaiting approval</b><p>${c.pending}</p>
        <div class="actions">${btn('approve','Approve and execute','primary')}${btn('cancel','Cancel run')}</div></aside>`:
      btn('dry','Dry run','primary')}
    ${btn('go:incidents','Review case →')}</section>
    <section>${history(c)}</section></div>`
}
function attack() {
  return '<p>Select an incident to examine the evidence behind a mapping. Technique matches are investigation leads.</p><div class="cards">'+scenarios.map(s=>{
    const related=cases.filter(c=>c.technique===s.technique)
    return `<section><small>${s.tactic}</small><h3>${s.technique}</h3>
      <b>${related.filter(active).length} active / ${related.length} total</b>${related.map(caseButton).join('')}</section>`
  }).join('')+'</div>'
}
function lab() {
  return '<p>Generate synthetic events and a matching training case. Each run is independent. No attacks or external requests.</p><div class="cards">'+
    scenarios.map((s,i)=>`<section><small>${s.technique} · ${s.count} events</small><h3>${s.name}</h3>
      <p>${s.reason}</p>${btn('run:'+i,'Run simulation →','primary')}</section>`).join('')+'</div>'
}
function rules() {
  return `<div class="split"><section><h2>Threshold rule</h2>
    <p>Count matching events in a sliding window within each scenario run. Preview only, no alerts created.</p>
    <label>Event type<select id="kind">${choices([...new Set(events().map(e=>e.kind))],rule.kind)}</select></label>
    <label>Group by<select id="key">${choices(['account','ip','host'],rule.key)}</select></label>
    <label>Threshold<input id="limit" type="number" min="1" max="20" required value="${rule.limit}"></label>
    <label>Window in seconds<input id="window" type="number" min="1" max="3600" required value="${rule.window}"></label>
    ${btn('preview','Preview matches','primary wide')}</section>
    <section id="matches" aria-live="polite">Choose parameters and preview the rule against ${events().length} events.</section></div>`
}
function preview() {
  for(const key of ['limit','window']) if(!byId(key).reportValidity()) return false
  rule={kind:byId('kind').value,key:byId('key').value,limit:+byId('limit').value,window:+byId('window').value}
  const hits=[]
  for(const c of cases) {
    const groups=new Map()
    for(const e of c.events) {
      const value=e[rule.key]
      if(e.kind!==rule.kind || value==='—') continue
      const group=(groups.get(value)||[]).filter(row=>e.at-row.at<=rule.window)
      group.push(e)
      groups.set(value,group)
      if(group.length>=rule.limit) hits.push(`<details><summary>Case #${c.id} · ${value} · ${group.length} events at ${time(e.at)}</summary>${group.map(evidence).join('')}</details>`)
    }
  }
  byId('matches').innerHTML=`<h2>${hits.length} threshold hits</h2><p>${rule.kind} · ≥ ${rule.limit} per ${rule.key} in ${rule.window}s</p>`+
    (hits.join('')||'No matching windows. Try a lower threshold or a wider window.')
}
// Lab v1 fixtures from lab.LIBRARY, quality.dataset and detection.CATALOG.
// Scenario, target, ATT&CK, threshold, threat volume, benign control, volume, unit.
// Every record shares one group. Distinct fields are unique within each trace.
const fixtures=[
  ['Brute force','Brute force','T1110',5,5,'Password typos',3,'failures'],
  ['Password spraying','Suspicious IP','T1110',3,3,'Shared kiosk retries',2,'accounts'],
  ['Unusual login','Unusual login','T1078',2,2,'Approved VPN switch',2,'source IPs'],
  ['Suspicious PowerShell','PowerShell burst','T1059.001',8,8,'Inventory scripts',4,'processes'],
  ['Privilege escalation indicators','Privilege warning','T1548.003',2,2,'Operator typo',1,'warnings'],
  ['Suspicious web requests','Web probe burst','T1190',3,3,'Authorized web audit',3,'requests'],
  ['Port scanning indicators','Simulated scan','T1046',5,5,'Approved service inventory',5,'ports']
]
const techniques=['T1110','T1110.001','T1110.003','T1078','T1059.001','T1046','T1548.003','T1190']
const versions=['v1 · Default (300s)','v2 · Wider (900s)','v3 · Tighter (10s)']
const windows=[300,900,10]
let revision=0

function benchmark(seconds) {
  const rows=[]
  const counts={TP:0,FP:0,FN:0,TN:0}
  for(const [scenario,target,code,threshold,n,control,volume,unit] of fixtures) {
    for(const [sample,threat,size,step] of [
      ['Burst',true,n,2],['Paced attempt',true,n,120],
      ['Single observation',false,1,0],[control,false,volume,15]
    ]) {
      const times=Array.from({length:size},(_,i)=>i*step)
      const peak=Math.max(...times.map(end=>times.filter(t=>t<=end && end-t<=seconds).length))
      const hit=peak>=threshold
      const outcome=(hit===threat?'T':'F')+(hit?'P':'N')
      counts[outcome]++
      rows.push({scenario,target,code,sample,threat,peak,threshold,unit,step,size,outcome})
    }
  }
  const {TP,FP,FN,TN}=counts
  const ratio=(n,d)=>d?n/d:null
  const scores=[ratio(TP,TP+FP),ratio(TP,TP+FN),ratio(2*TP,2*TP+FP+FN),ratio(FP,FP+TN)]
  const coverage=techniques.map(code=>{
    const tests=rows.filter(r=>r.code===code && r.threat)
    return [code, fixtures.filter(f=>f[2]===code).length, tests.length, tests.filter(r=>r.outcome==='TP').length]
  })
  return {rows,counts,scores,coverage}
}

function quality() {
  return `<section class="benchmark">
    <h2>${icon('quality')} Detection Engineering Quality Analyzer</h2>
    <p>Lab v1 · Synthetic sequences only. These scores do not estimate production accuracy.</p>
    <div class="actions"><select aria-label="Rule version" id="revision">${choices(versions,versions[revision])}</select>
    ${btn('benchmark','Run benchmark','primary')}</div>
    <p>1. Inspect v1 misses. &nbsp; 2. Run v2 to catch slower attempts. &nbsp; 3. Try v3 to cut false alarms and check which threats slip through.</p>
    </section><div id="scores" aria-live="polite">${scoreboard()}</div>`
}

function scoreboard() {
  const base=benchmark(windows[0]), result=benchmark(windows[revision])
  const {rows,counts,coverage}=result
  const regressions=rows.filter((r,i)=>r.outcome.startsWith('F') && base.rows[i].outcome.startsWith('T'))
  const fixed=rows.filter((r,i)=>r.outcome.startsWith('T') && base.rows[i].outcome.startsWith('F'))
  const pct=x=>x===null?'N/A':(100*x).toFixed(1)+'%'
  const table=(headers,data)=>`<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead>
    <tbody>${data.map(row=>`<tr>${row.map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table>`
  return `<div class="row"><h2>${versions[revision]} · ${rows.length} sequences</h2>
    <b class="${regressions.length?'High':''}">${revision?
      (regressions.length?'Regression warning · '+regressions.length+' new failures':'No regressions')+' · '+fixed.length+' fixed vs v1':'Baseline · one decision per sequence'}</b></div>
    <div class="stats">${['Precision','Recall','F1','False-positive rate'].map((label,i)=>
      `<section>${label}<strong>${pct(result.scores[i])}</strong>${revision?'v1 · '+pct(base.scores[i]):['True alerts / alerts','Caught / threats','Precision & recall balance','False alarms / benign'][i]}</section>`).join('')}</div>
    <div class="cards"><section><h2>Confusion matrix</h2>
      ${table(['Expected','Alert','Quiet'],[['Threat',counts.TP+' TP',counts.FN+' FN'],['Benign',counts.FP+' FP',counts.TN+' TN']])}
      <h4>What changed?</h4><p>${[
        'Paced attempts arrive every 120 seconds. A 300-second window sees at most three of them. Approved activity can still cross a threshold.',
        'A longer window captures slower threats but still flags approved bursts. More unrelated events can accumulate in a long window.',
        'A short window separates approved activity spaced 15 seconds apart. It also splits paced threats and even some fast bursts.'
      ][revision]}</p></section>
    <section><h2>MITRE ATT&CK coverage</h2>
      ${table(['ID','Rules','Tests','Caught'],coverage.map(([id,m,t,h])=>[id,m,t,t?h:'—']))}
      <small>Mapped rules · threat sequences tested · threats detected</small></section></div>
    <section><h2>Decision review · ${counts.FP} false alarms · ${counts.FN} misses</h2>
    <p>Expand a sequence to inspect its threshold and expected label. Failures appear first.</p>
    ${rows.map((r,i)=>({...r,prior:base.rows[i].outcome})).sort((a,b)=>a.outcome.localeCompare(b.outcome)).map(r=>
      `<details><summary><b class="${r.outcome.startsWith('F')?'Medium':''}">${revision?r.prior+' → ':''}${r.outcome}</b> · ${r.scenario} / ${r.sample}</summary>
      <p>${r.code} · ${r.target} · Expected ${r.threat?'threat':'benign'} · ${r.size} observations${r.size>1?' spaced '+r.step+'s apart':''}.</p>
      Peak ${r.peak} of ${r.threshold} required ${r.unit} within ${windows[revision]}s.
      ${r.outcome==='FN'?'Missed because the observations fell across multiple windows.':r.outcome==='FP'?'False alarm because benign activity met the same threshold as a threat.':r.threat?'Threat detected.':'Correctly stayed quiet.'}</details>`).join('')}</section>`
}

function log(text) {
  clock+=1
  current.log.unshift([clock,text])
  message(text.split(' · ')[0])
}
function act(action) {
  const [name,arg]=action.split(':')
  const c=current
  switch(name) {
    case 'benchmark':
      revision=byId('revision').selectedIndex
      byId('scores').innerHTML=scoreboard()
      return
    case 'go': return navigate(arg)
    case 'case':
      current=cases.find(item=>item.id===Number(arg))
      return navigate('incidents')
    case 'node':
      focusNode=arg
      graph()
      byId('graph').querySelector('[data-action="node:'+arg+'"]').focus({preventScroll:true})
      if(matchMedia('(max-width: 850px)').matches) byId('inspect').scrollIntoView({block:'nearest'})
      return
    case 'in': case 'out': case 'fit':
      zoom=name==='fit'?1:Math.min(2,Math.max(1,zoom+(name==='in' ? 0.25 : -0.25)))
      return graph()
    case 'run':
      if(cases.length>=40) return message('Training limit reached. Reset Demo to start over.')
      clock+=90
      addRun(Number(arg))
      navigate('overview')
      return message(current.events.length+' synthetic events · '+current.name)
    case 'preview':
      if(preview()===false) return
      if(matchMedia('(max-width: 850px)').matches) byId('matches').scrollIntoView({block:'nearest'})
      return
    case 'save': {
      const note=byId('note').value.trim(), status=byId('status').value, owner=byId('owner').value
      if(status==='Resolved' && !note) return message('Add a resolution note first.')
      if(!note && c.status===status && c.owner===owner) return message('No changes to save.')
      if(c.pending) log('Preview expired · Case changed')
      c.pending=false
      c.owner=owner
      c.status=status
      log([status,owner,note].filter(Boolean).join(' · '))
      break
    }
    case 'dry':
      if(!active(c)||c.pending) return
      c.pending='Triage · '+c.events.length+' events reviewed for '+c.technique+'. '+c.reason
      log('Dry run · Awaiting approval')
      break
    case 'approve': case 'cancel':
      if(!active(c)||!c.pending) return
      if(name==='approve') {
        c.owner='Reviewer'
        c.status='Investigating'
        log('Approved and executed · Reviewer · Investigating · '+c.pending)
      } else log('Run cancelled')
      c.pending=false
      break
    default:return
  }
  render()
}
main.onclick=e=>{
  const target=e.target.closest('[data-action]')
  if(target) act(target.dataset.action)
}
main.onkeydown=e=>{
  if(e.target.matches('.vertex') && ['Enter',' '].includes(e.key)) {
    e.preventDefault()
    act(e.target.dataset.action)
  }
}
main.oninput=e=>{
  if(e.target.id==='query') {query=e.target.value.trim().toLowerCase();showEvents()}
  if(view==='rules') byId('matches').textContent='Preview to apply these changes.'
}
main.onchange=e=>{
  if(e.target.id==='filter') {filter=e.target.value;showEvents()}
  if(e.target.id==='scope') {
    current=cases.find(c=>c.id===Number(e.target.value))
    focusNode='incident'
    zoom=1
    render()
    byId('scope').focus({preventScroll:true})
  }
}
document.querySelector('nav').onclick=e=>{
  const button=e.target.closest('button')
  if(button) act(button.dataset.action)
}
byId('reset').onclick=()=>{reset();message('Demo restored · All changes cleared')}
reset()
if(location.hash==='#quality') navigate('quality')
