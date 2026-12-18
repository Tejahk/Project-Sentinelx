// The only edges are fields observed on an event and stored evidence links.
const glyphs = {
  Source:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
  Account:'M8 8a4 4 0 1 0 8 0 4 4 0 1 0-8 0M4 21v-2q0-5 8-5t8 5v2z',
  Endpoint:icons.endpoints,
  Incident:'M12 2 21 6v6q0 6-9 10-9-4-9-10V6zM12 8v5m0 3v.1',
  Copilot:'M10 3l2.8 7L20 13l-7.2 2.8L10 23l-2.8-7.2L0 13l7.2-3zM19 1v6m-3-3h6'
}
function symbol(name, size=18) {
  const icon = svg('svg',{viewBox:'0 0 24 24',width:size,height:size,fill:'none',
    stroke:'currentColor','stroke-width':1.7,'stroke-linejoin':'round','stroke-linecap':'round','aria-hidden':true})
  icon.append(svg('path',{d:glyphs[name] || icons[name]}))
  return icon
}

function lifecycle(item, root) {
  const entries = []
  if (item.detected != null) entries.push([item.detected,'Detected'])
  for (const a of [...item.actions].reverse()) {
    if (a.action.startsWith('Note added') || a.action.startsWith('SOAR #')) entries.push([a.ts,a.action+' · '+a.actor])
  }
  root.replaceChildren()
  root.className = 'steps'
  for (const [ts,label] of entries.slice(-3)) {
    const row = node('div',label)
    row.append(node('small',stamp(ts)))
    root.append(row)
  }
  if (!entries.length) root.append(node('small','No lifecycle records.'))
}

function assistantPanel(item, root) {
  root.replaceChildren()
  if (role !== 'analyst') return
  const box = node('div','','assistant')
  const title = node('b','AI Copilot')
  title.prepend(symbol('Copilot',17))
  const result = node('div','','answer')
  const analyze = button('Request AI analysis',async () => {
    result.textContent = 'Preparing briefing…'
    try {
      const data = await api(scoped('copilot'),'POST',{alert:item.id, ai:true})
      result.replaceChildren()
      showBrief(result,item.id,data)
      result.scrollIntoView({block:'nearest'})
    } catch (err) { result.textContent = err.message }
  })
  box.append(title,node('small','Only the public rule description goes to the configured AI provider.'),analyze,result)
  root.append(box)
}

const graph = (() => {
  const canvas = $('network')
  const palette = {Source:'#44dec6',Account:'#b7a3ff',Endpoint:'#6abaff',Event:'#85baba',High:'#ff7579',Medium:'#f5bc66'}
  const kinds = ['Source','Account','Endpoint','Event','High','Medium']
  for (const type of kinds) {
    const key = node('span', ['High','Medium'].includes(type) ? type+' incident' : type, type)
    key.prepend(svg('svg',{width:9,height:9,viewBox:'0 0 10 10'}))
    key.firstChild.append(svg('circle',{cx:5,cy:5,r:4,fill:palette[type]}))
    $('legend').append(key)
  }
  let data, stream, focus, layer, drag, width, height, signature, version = 0
  let nodes = new Map(), edges = [], scale=1, x=0, y=0

  function model() {
    const filter = $('graphFilter').value
    const cases = new Map(data.alerts.map(a=>[a.id,a]))
    nodes = new Map()
    edges = []
    function add(kind,value,record) {
      const id = kind+':'+value
      if (!nodes.has(id)) nodes.set(id,{id,kind,value,record,neighbors:[],color:palette[record?.severity || kind]})
      return nodes.get(id)
    }
    const source = $('graphSource').value
    const events = data.events.filter(e=>!source || e.source===source).filter(e=>!filter || (filter==='free' ? !e.alerts.length :
      e.alerts.some(id=>cases.get(id)?.severity===filter))).slice(0,16)
    // Bound the quadratic layout even when many rule revisions share evidence.
    const linked=new Set(events.flatMap(e=>e.alerts).filter(id=>!filter || cases.get(id)?.severity===filter))
    const visible=new Set([...linked].sort((a,b)=>Number(cases.get(b)?.severity==='High')-
      Number(cases.get(a)?.severity==='High') || b-a).slice(0,24))
    $('graphLimit').hidden=linked.size<=visible.size
    $('graphLimit').textContent=linked.size>visible.size ?
      'Showing 24 of '+linked.size+' incidents, high severity first. Select an event for all linked cases.' : ''
    for (const e of events) {
      const event = add('Event',e.id,e)
      function link(other) {
        event.neighbors.push(other)
        other.neighbors.push(event)
        edges.push([event,other])
      }
      link(add('Source',e.ip))
      if (e.hostname) link(add('Endpoint',e.hostname))
      if (e.account) link(add('Account',e.account))
      for (const id of e.alerts) {
        const a = cases.get(id)
        if (a && visible.has(id)) link(add('Incident',id,a))
      }
    }
    $('graphScope').textContent = (stream==='1'?'Simulated':'Live')+' · '+events.length+' recent events'
    $('graphSize').textContent = nodes.size+' nodes   /   '+edges.length+' links'
    $('graphEmpty').hidden = !!nodes.size
    $('graphEmpty').textContent = nodes.size ? '' : 'No matching events in the latest 50 records.'
    const preferred = data.alerts.find(a=>a.severity==='High' && nodes.has('Incident:'+a.id))
    if (!nodes.has(focus)) focus = preferred ? 'Incident:'+preferred.id :
      [...nodes.values()].find(n=>n.kind==='Incident')?.id || nodes.keys().next().value
  }

  // Deterministic spring layout. Positions carry no location or direction meaning.
  function place() {
    const all = [...nodes.values()]
    const aspect = Math.max(.75, Math.min(2.6, canvas.clientWidth / canvas.clientHeight))
    const area = Math.max(210000, all.length*11800)
    width = Math.sqrt(area*aspect)
    height = width/aspect
    // Keep the controls and the graph count outside the node field.
    const unit = Math.max(width/canvas.clientWidth, height/canvas.clientHeight)
    const right = width - Math.max(64, 48*unit+32)
    const bottom = height - Math.max(50, 31*unit+28)
    function bound(n) {
      n.x = Math.max(45, Math.min(right,n.x))
      n.y = Math.max(38, Math.min(bottom,n.y))
    }
    canvas.setAttribute('viewBox', '0 0 '+width+' '+height)
    all.forEach((n,i)=>{
      const theta = i*2.4
      n.x = width*(.5+.32*Math.cos(theta))
      n.y = height*(.5+.32*Math.sin(theta))
      n.r = n.kind==='Event'?6:n.kind==='Incident'?22:17
    })
    for (let iteration=0;iteration<170;iteration++) {
      for (const n of all) {
        n.dx = (width/2-n.x)*.021
        n.dy = (height/2-n.y)*.065
      }
      function move(a,b,force) {
        const dx=(a.x-b.x)*force, dy=(a.y-b.y)*force
        a.dx+=dx; a.dy+=dy; b.dx-=dx; b.dy-=dy
      }
      // A hub with many observations should not pull every neighbor onto its label.
      for (const [a,b] of edges) move(a,b,-.074/Math.max(1,Math.sqrt(b.neighbors.length/4)))
      for (let i=0;i<all.length;i++) {
        const a=all[i]
        for (let j=0;j<i;j++) {
          const b=all[j]
          const d = Math.max(1,Math.hypot(a.x-b.x,a.y-b.y))
          const min = a.r+b.r+(a.r>6 && b.r>6 ? 58 : 27)
          move(a,b,69000/(d*d*d) + Math.max(0,min-d)*.4/d)
        }
      }
      const cool = 1-iteration/180
      for (const n of all) {
        n.x += Math.min(20,Math.max(-20,n.dx))*cool
        n.y += Math.min(20,Math.max(-20,n.dy))*cool
        bound(n)
      }
    }
    // Springs can push connected nodes against the same boundary.
    for (let pass=0;pass<32;pass++) {
      let settled=true
      for (let i=0;i<all.length;i++) {
        const a=all[i]
        for (let j=0;j<i;j++) {
          const b=all[j]
          const dx=a.x-b.x, dy=a.y-b.y
          const distance=Math.hypot(dx,dy)
          const gap=a.r+b.r+24-distance
          if (gap<.1) continue
          settled=false
          const x=distance ? dx/distance : .707
          const y=distance ? dy/distance : .707
          a.x+=x*gap/2; a.y+=y*gap/2
          b.x-=x*gap/2; b.y-=y*gap/2
          bound(a)
          bound(b)
        }
      }
      if (settled) break
    }
  }
  function transform() {
    layer?.setAttribute('transform', 'translate('+x+' '+y+') scale('+scale+')')
    $('fitGraph').disabled = !nodes.size
    $('zoomIn').disabled = !nodes.size || scale>=4
    $('zoomOut').disabled = !nodes.size || scale<=.6
  }
  function fit() { x=y=0; scale=1; transform() }
  function zoom(factor,cx=width/2,cy=height/2) {
    const next=Math.min(4,Math.max(.6,scale*factor))
    x=cx-(cx-x)*next/scale
    y=cy-(cy-y)*next/scale
    scale=next
    transform()
  }
  function short(value) {
    return value.length>16 ? value.slice(0,6)+'…'+value.slice(-5) : value
  }
  function draw() {
    if (!layer || !nodes.get(focus)?.el) place()
    layer = svg('g',{})
    canvas.replaceChildren(layer)
    for (const [a,b] of edges) {
      const midX = (a.x+b.x)/2+(b.y-a.y)*.12
      const midY = (a.y+b.y)/2-(b.x-a.x)*.12
      const active = a.id===focus || b.id===focus
      const related = a.neighbors.some(n=>n.id===focus)
      layer.append(svg('path',{d:'M'+a.x+' '+a.y+' Q'+midX+' '+midY+' '+b.x+' '+b.y,
        fill:'none',stroke:b.color,'stroke-opacity':active ? .8 : related ? .32 : .15,'stroke-width':active?1.6:1.1}))
    }
    // Reserve icon space first, then place the selected label before others.
    const ordered = [...nodes.values()].sort((a,b)=>Number(b.id===focus)-Number(a.id===focus))
    const boxes = ordered.map(n=>{
      const r=n.r+(n.id===focus ? 10 : 5)
      return [n.x-r,n.y-r,n.x+r,n.y+r]
    })
    const unit=Math.max(width/canvas.clientWidth,height/canvas.clientHeight)
    boxes.push([width-48*unit,height-116*unit,width,height],
      [0,height-30*unit,165*unit,height])
    for (const n of ordered) {
      const label = n.kind==='Incident' ? '#'+n.value+' '+n.record.rule : n.kind==='Event' ? '#'+n.value+' '+n.record.kind : n.value
      const chosen = n.id===focus
      const g = svg('g',{transform:'translate('+n.x+' '+n.y+')',class:'vertex',tabindex:0,role:'button',
        'aria-label':n.kind+' '+label, 'aria-pressed':chosen,color:n.color,'data-kind':n.kind})
      const title=svg('title',{})
      title.textContent=n.kind+' · '+label
      g.append(title)
      const ring=(r,fill,opacity,stroke='none')=>svg('circle',{r,fill,'fill-opacity':opacity,stroke})
      if (chosen) {
        g.append(ring(n.r+14,n.color,.08),ring(n.r+7,n.color,.1,n.color))
      }
      g.append(ring(n.r+4,n.color,.08),ring(n.r,'#0b181a',1),ring(n.r,n.color,n.r===6 ? .7 : .13,n.color))
      if (n.r>6) {
        const glyph=symbol(n.kind,n.r)
        glyph.setAttribute('x',-n.r/2)
        glyph.setAttribute('y',-n.r/2)
        g.append(glyph)
      }
      layer.append(g)
      if (n.r>6 || chosen) {
        const text=svg('text',{'text-anchor':'middle','font-size':Math.max(12,10.5*unit)})
        g.append(text)
        const compact=n.record ? '#'+n.value : short(n.value)
        const full=n.kind==='Incident' ? '#'+n.value+' '+short(n.record.rule) : compact
        // Measure actual glyphs, including bold selection, instead of estimating by length.
        let placed=false
        for (const caption of new Set([full,compact])) {
          text.textContent=caption
          const size=text.getBBox()
          const w=size.width/2+4, h=size.height/2+3
          const r=n.r+(chosen ? 12 : 7)
          for (const [dx,dy] of [[0,r+h],[0,-r-h],[r+w,0],[-r-w,0]]) {
            const cx=Math.max(w+3,Math.min(width-w-3,n.x+dx)), cy=n.y+dy
            const left=cx-w, right=cx+w, top=cy-h, bottom=cy+h
            if (top<2 || bottom>height-2 ||
                boxes.some(([l,t,r,b])=>left<r && right>l && top<b && bottom>t)) continue
            boxes.push([left,top,right,bottom])
            text.setAttribute('x',cx-n.x)
            text.setAttribute('y',dy-size.y-size.height/2)
            placed=true
            break
          }
          if (placed) break
        }
        if (!placed) text.remove()
      }
      g.onclick=()=>choose(n.id)
      g.onkeydown=e=>{
        if (['Enter',' '].includes(e.key)) { e.preventDefault(); choose(n.id); n.el.focus() }
      }
      n.el=g
    }
    transform()
  }
  function choose(id) {
    focus=id
    draw()
    inspectNode()
  }
  async function inspectNode() {
    const current = ++version
    const n=nodes.get(focus), root=$('focusContent')
    root.replaceChildren()
    $('focusKind').textContent=n?.kind || ''
    if (!n) {
      root.append(node('p','Select a graph node to inspect its evidence.','empty'))
      return
    }
    if (n.kind==='Incident') {
      const a=n.record
      const tags=node('div','','chips')
      tags.append(node('span',a.severity,a.severity),node('span',a.priority),node('span',a.status))
      root.append(tags,node('h3','#'+a.id+'  '+a.rule),node('p',a.reason),
        node('small',[a.technique,a.risk && 'Risk '+a.risk+'/100',a.owner || 'Unassigned'].filter(Boolean).join('   ·   ')))
      const open=button('Open investigation  →',()=>openCase(a.id))
      open.className='outline'
      const steps=node('div','Loading lifecycle…'), assistant=node('div','')
      root.append(open,assistant,steps)
      assistantPanel(a,assistant)
      try {
        const item=await api('incidents/'+a.id)
        if (version===current && String(item.simulated)===stream) {
          lifecycle(item,steps)
          steps.prepend(node('h4','Incident lifecycle'))
          const evidence=node('details','')
          evidence.append(node('summary',item.evidence.length+' evidence records'),...item.evidence.map(evidenceRow))
          root.append(evidence)
        }
      } catch { if (version===current) steps.textContent='Evidence unavailable. Refresh to retry.' }
    } else {
      root.append(node('h3',n.kind==='Event'?'Event #'+n.value:n.value))
      if (n.kind==='Event') {
        const row=evidenceRow(n.record)
        row.open=true
        root.append(row)
      } else {
        root.append(button('Hunt identifier →',()=>pivot(n.value)),node('h4','Observed events'))
        for (const event of n.neighbors) root.append(evidenceRow(event.record))
      }
      root.append(node('h4','Connected nodes'))
      const chips=node('div','','chips')
      for (const other of n.neighbors) chips.append(button(other.kind+' '+short(String(other.value)),()=>choose(other.id)))
      root.append(chips)
    }
    root.scrollTop=0
  }

  function refresh(snapshot,source,force=false) {
    if (source!==$('source').value || view!=='overview') return
    const ids=new Set(snapshot.events.flatMap(e=>e.alerts))
    const next=JSON.stringify([source,snapshot.events,snapshot.alerts.filter(a=>ids.has(a.id))])
    if (!force && next===signature) return
    const previous=nodes.get(focus)
    signature=next
    data=snapshot
    stream=source
    model()
    draw()
    if (!force && previous?.kind==='Incident' && previous.id===focus &&
        JSON.stringify(previous.record)===JSON.stringify(nodes.get(focus).record)) return
    inspectNode()
  }
  function reset() {
    version++
    data=stream=signature=focus=layer=drag=null
    nodes.clear()
    edges=[]
    $('graphLimit').hidden=true
    $('graphSource').value=$('graphFilter').value=''
    $('network').replaceChildren()
    for (const id of ['focusContent','graphScope','graphSize','focusKind']) $(id).replaceChildren()
    $('analysis').classList.remove('expanded')
    $('expandGraph').setAttribute('aria-pressed','false')
    $('expandGraph').title='Expand graph'
    $('expandGraph').setAttribute('aria-label','Expand graph')
    fit()
  }
  $('graphSource').onchange=$('graphFilter').onchange=()=>{ fit(); refresh(data,stream,true) }
  $('zoomIn').onclick=()=>zoom(1.25)
  $('zoomOut').onclick=()=>zoom(.8)
  $('fitGraph').onclick=fit
  $('expandGraph').onclick=()=>{
    const wide=$('analysis').classList.toggle('expanded')
    $('expandGraph').setAttribute('aria-pressed',String(wide))
    $('expandGraph').title=wide?'Restore layout':'Expand graph'
    $('expandGraph').setAttribute('aria-label',$('expandGraph').title)
    draw()
  }
  function point(e) {
    return new DOMPoint(e.clientX,e.clientY).matrixTransform(canvas.getScreenCTM().inverse())
  }
  canvas.onwheel=e=>{
    if (!e.ctrlKey && !e.shiftKey) return
    e.preventDefault()
    const p=point(e)
    zoom(e.deltaY>0 ? .85 : 1.18,p.x,p.y)
  }
  canvas.onpointerdown=e=>{
    if (e.target.closest('.vertex')) return
    canvas.setPointerCapture(e.pointerId)
    drag=point(e)
  }
  canvas.onkeydown=e=>{
    const delta={ArrowLeft:[40,0],ArrowRight:[-40,0],ArrowUp:[0,40],ArrowDown:[0,-40]}[e.key]
    if (!delta || !nodes.size) return
    e.preventDefault()
    x+=delta[0]
    y+=delta[1]
    transform()
  }
  // Some browsers coalesce the last move with pointer release.
  canvas.onpointermove=canvas.onpointerup=e=>{
    if (!drag || !canvas.hasPointerCapture(e.pointerId)) return
    const p=point(e)
    x+=p.x-drag.x; y+=p.y-drag.y; drag=p
    transform()
  }
  canvas.onlostpointercapture=()=>{drag=null}
  let dimensions
  new ResizeObserver(()=>{
    if (!canvas.clientWidth || !data) return
    const size=canvas.clientWidth+'x'+canvas.clientHeight
    if (size!==dimensions) { dimensions=size; fit(); layer=null; draw() }
  }).observe(canvas)
  return {refresh,reset}
})()

// Every point represents a real hourly bucket, including zero-count hours.
function spark(points,id,buckets) {
  const w=buckets?440:115, h=buckets?85:36
  const chart=svg('svg',{viewBox:'0 0 '+w+' '+(buckets?h+26:h+4),role:'img',
    'aria-label':'Hourly counts over 24 hours: '+points.join(', ')})
  const gradient=svg('linearGradient',{id,x1:0,y1:0,x2:0,y2:1})
  gradient.append(svg('stop',{offset:0,'stop-color':'currentColor','stop-opacity':.32}),
    svg('stop',{offset:1,'stop-color':'currentColor','stop-opacity':0}))
  chart.append(gradient)
  const peak=Math.max(...points,1)
  const path=points.map((v,i)=>(i?'L':'M')+(i*(w-12)/23+6)+' '+(h-3-v*(h-9)/peak)).join(' ')
  chart.append(svg('path',{d:path+' L'+(w-6)+' '+h+' L6 '+h+' Z',fill:'url(#'+id+')'}),
    svg('path',{d:path,fill:'none',stroke:'currentColor','stroke-width':buckets?2:1.6,'stroke-linejoin':'round'}))
  points.forEach((v,i)=>{
    const px=i*(w-12)/23+6
    const marker=svg('rect',{x:px-w/48,y:0,width:w/24,height:h,fill:'transparent'})
    const tip=svg('title',{})
    tip.textContent=(buckets?stamp(buckets[i].ts):(23-i)+'h ago')+' · '+v
    marker.append(tip)
    chart.append(marker)
    if (buckets && i%4===0) {
      const text=svg('text',{x:px,y:h+18,fill:'#91a4a6','font-size':11})
      text.textContent=new Date(buckets[i].ts*1000).toTimeString().slice(0,5)
      chart.append(text)
    }
  })
  return chart
}
