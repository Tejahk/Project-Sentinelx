// Read existing synthetic revisions only. No evaluation control writes to the builder.
async function loadQuality() {
  const root=$('quality')
  root.replaceChildren()
  if ($('source').value!=='1') {
    root.append(panel('Synthetic evaluations only','Select Simulated events to evaluate rules. Live telemetry is never replayed.'))
    return
  }
  const meta=await api(scoped('quality'))
  const setup=panel('Detection quality · Lab v1',
    'One prediction per synthetic sequence. Test the seven built-in lab targets or preview a saved simulation rule, even if disabled. No changes to rules or incidents.')
  const fields=node('div','','ruleFields')
  const names=Object.keys(meta.versions)
  const mode=control(fields,'Rule set',['Built-in targets',...names.map(n=>'Custom · '+n)],'Built-in targets')
  const version=control(fields,'Candidate',[],'')
  const baseline=control(fields,'Compare with',[],'')
  const scenario=control(fields,'Labelled dataset',meta.scenarios,meta.scenarios[0])
  const selectedName=()=>names[mode.selectedIndex-1]
  function versions() {
    const prior=meta.versions[selectedName()].filter(v=>v<Number(version.value))
    baseline.replaceChildren(new Option('No comparison',''),...prior.map(v=>new Option('v'+v,v)))
    baseline.selectedIndex=prior.length?1:0
  }
  mode.onchange=()=>{
    for (const el of [version,baseline,scenario]) el.parentElement.hidden=!mode.selectedIndex
    if (!mode.selectedIndex) return
    version.replaceChildren(...meta.versions[selectedName()].map(v=>new Option('v'+v,v)))
    versions()
  }
  version.onchange=versions
  mode.onchange()
  const controls=node('div','','chips')
  if (role==='analyst') {
    setup.append(fields)
    const run=button('Run evaluation', async ()=>{
      const data=mode.selectedIndex?{mode:'custom',name:selectedName(),version:Number(version.value),
        baseline:baseline.value?Number(baseline.value):null,scenario:scenario.value}:{mode:'builtin'}
      const result=await api(scoped('quality'),'POST',data)
      history.add(historyOption(result),0)
      if (history.length>25) history.remove(25)
      history.disabled=false
      history.selectedIndex=0
      showQuality(result)
    })
    run.className='primary'
    controls.append(run,button('Open rule builder',()=>navigate('builder')))
  }
  const history=control(controls,'History · latest 25',[],'')
  const historyOption=row=>new Option('#'+row.id+' · '+row.title+' · '+stamp(row.created),row.id)
  for (const row of meta.history) history.add(historyOption(row))
  history.disabled=!meta.history.length
  history.onchange=action(async ()=>showQuality(await api(scoped('quality/'+history.value))))
  const output=node('div','')
  output.id='qualityResult'
  setup.append(controls)
  root.append(setup,output)
  if (!meta.history.length) {
    output.append(panel('No evaluations yet',role==='analyst'?'Run a benchmark to populate this workspace.':'An analyst or admin can run an evaluation.'))
    return
  }
  showQuality(await api(scoped('quality/'+history.value)))
}

function showQuality(report) {
  const root=$('qualityResult')
  const pct=n=>n==null?'N/A':(100*n).toFixed(1)+'%'
  const overview=panel('#'+report.id+' · '+report.title,
    report.suite+' · '+stamp(report.created)+' · '+report.actor+' · '+report.rows.length+' sequences · N/A means undefined')
  const cards=stats()
  for (const [name,key] of [['Precision','precision'],['Recall','recall'],['F1','f1'],['False-positive rate','fpr']]) {
    const tile=badge(name,pct(report.metrics[key]))
    if (report.baseline) tile.append(node('small','Baseline · '+pct(report.baseline[key])))
    cards.append(tile)
  }
  overview.append(cards)
  if (report.baseline) overview.append(node('b',report.regressions?
    'Regression warning · '+report.regressions+' previously correct predictions failed':'No new failing sequences',
    report.regressions?'High':''))
  if (role==='analyst') {
    const links=node('div','','chips')
    for (const fmt of ['pdf','csv']) links.append(button('Export '+fmt.toUpperCase(),async ()=>{
      const file=await api('quality/'+report.id+'/report?format='+fmt+'&simulated=1','POST')
      downloadFile(file,'sentinel-synthetic-quality-'+report.id+'.'+fmt)
    }))
    overview.append(links)
  }
  function grid(id,title,hint) {
    const box=panel(title,hint)
    const target=node('div','')
    target.id=id
    box.append(target)
    root.append(box)
  }
  root.replaceChildren(overview)
  grid('confusion','Confusion matrix','Rows are expected labels. Columns are actual rule decisions.')
  const m=report.metrics
  table('confusion',['Expected','Detected','No detection'],[
    ['Threat',node('b',m.TP+' TP'),node('span',m.FN+' FN',m.FN?'High':'')],
    ['Benign',node('span',m.FP+' FP',m.FP?'Medium':''),node('b',m.TN+' TN')]])
  grid('predictions','Expected vs actual','TP and TN are correct. FP is a false alarm. FN is a missed threat. All inputs use the lab source.')
  const failures=node('input','')
  failures.type='checkbox'
  const label=node('label','')
  label.append(failures,' Show failures only')
  $('predictions').before(label)
  failures.onchange=()=>{
    const rows=report.rows.filter(r=>!failures.checked || r.outcome.startsWith('F'))
    table('predictions',['Target','Sequence','Expected','Actual','Prior','Reason'],rows.map(r=>{
      const target=node('div',r.scenario)
      target.append(node('small',r.rule+' · '+r.technique))
      const sample=node('div',r.sample)
      sample.append(node('small',r.trace))
      const actual=node('b',r.outcome+(r.regression?' · Regression':''),r.outcome.startsWith('F')?'High':'')
      return [target,sample,r.expected?'Threat':'Benign',actual,r.before||'N/A',r.reason]
    }),'No failures in this evaluation.')
  }
  failures.onchange()
  grid('qualityCoverage','MITRE ATT&CK coverage','Mapped counts candidate rules. Tested counts labelled threat sequences by their own technique, regardless of the rule mapping.')
  table('qualityCoverage',['Technique','Mapped','Tested','Detected'],report.coverage.map(r=>
    [r.code,r.mapped,r.tested,r.tested?r.detected+' / '+r.tested:'Untested']))
  $('sync').textContent='Synthetic only · Evaluation #'+report.id
}
