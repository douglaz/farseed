// Offline page render regression: real DOM/CSS at phone widths, no worker or service calls.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile, mkdtemp, rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {launchBrowser, pageSources, writePage} from './offline-page.mjs';
import {assertMobileLayout} from './serve-browser.mjs';

const boot = await readFile('www/boot.js', 'utf8');
// The fixture matrix was independently encoded as Model 2, version 5-L, mask 0.
const qrSource = boot.slice(boot.indexOf('const invoiceQrMatrix ='), boot.indexOf('const invoiceQr ='));
const qr = new Function(`${qrSource} return invoiceQrMatrix('lnbc1fixtureinvoice');`)();
assert.equal(createHash('sha256').update(Buffer.from(qr.flat().map(Number))).digest('hex'),
  'a3208c61a6e68a9dc60b00669d1fd8cd848e62486eb31cb43ef6f5f3df56ef2e', 'QR encodes the complete invoice');
const sources = await pageSources();
// The pause reasons the page words itself are the store's own strings.
const storeSource = await readFile('src/store/poc.rs', 'utf8');
assert.ok(storeSource.includes('"Installation declaration rejected; Resume to request another proposal."'), 'reject pause reason');
assert.ok((await readFile('src/poc/completion.rs', 'utf8')).includes('pub const FINDINGS: &str = "Handed over with findings";'), 'findings pause reason');
const prefix = sources.boot.slice(0, sources.boot.indexOf('\nlet worker;'));
const workspace = sources.ui;
function checkCard(expectedWidth) {
  if (innerWidth !== expectedWidth) throw Error(`wrong phone viewport: ${innerWidth}`);
  const check = (ok, label) => { if (!ok) throw Error(label); };
  const task = {id:'task-a', machine:'test machine', start_session:'session-a', status:'running', goal:'Install a service.',
    template:'control-center@1', block_origins:{}, requests:10, steps:23, limits:{requests:100,steps:200},
    completed:[], verification:[], cycle_timings:[{cycle:1}], reply_tools:['run_step_block']};
  const store = {state:'unlocked', seed_backup_stage:'inactive', lifecycle_state:'running', lifecycle_generation:1,
    credit:{can_start:true}, procurement:{machine:'test machine',phase:'handed_off'},
    poc_targets:[{machine:'test machine'}],
    sessions:[{identity:'session-a',session_state:'active',bound_set:['test machine']}], tasks:[task]};
  const append = (step, block, exit = 0) => {
    const id = 'call-' + task.completed.length;
    task.completed.push([id, {name:'exec', arguments:{command:'true # ' + id}}, {content:{exit_status:exit,job:id}}]);
    task.block_origins[id] = {step,block};
  };
  for (let i = 1; i <= 5; i++) { append(i,'Do'); append(i,'Wait'); append(i,'Check'); }
  const card = () => document.querySelector('[data-task="task-a"]');
  const rows = () => [...card().querySelectorAll('p')].map(p => p.textContent);
  const button = text => [...card().querySelectorAll('button')].find(b=>b.textContent===text);
  $('progress').closest('details').open = true;
  const renderCard = () => render(store, true);
  const measure = () => ({nodes:card().querySelectorAll('*').length, status:card().querySelector('[data-task-status]').getBoundingClientRect().height,
    help:button('What if I close this page?').getBoundingClientRect().top, resume:button('Resume').getBoundingClientRect().top});
  // Count creations, not just the final DOM: building then throwing away 60 rows must fail too.
  const createElement = document.createElement.bind(document);
  let created = 0;
  document.createElement = (...args) => { created++; return createElement(...args); };
  renderCard();
  assertMobileLayout();
  check(!rows().some(s=>s.startsWith('Ran: ')), 'raw commands start folded');
  check(card().dataset.completedCommands==='15', 'numeric harness fallback count');
  check(card().querySelectorAll('details')[0].open===false, 'completed steps start folded');
  check(rows().filter(s=>/^Step \d+:/.test(s)).length===5, 'one summary per step');
  check(rows().includes('Step 5: install the AI agent and its dashboard, done. '), 'named step completion');
  check(button('Resume').checkVisibility(), 'controls are visible at the phone viewport');
  const base = measure();
  const counts = [];
  for (let i=0;i<70;i++) {
    append(5, 'Check');
    created=0; renderCard();
    counts.push(created);
    check(JSON.stringify(measure())===JSON.stringify(base), 'folded 60+ commands keep node count, status height and controls fixed');
  }
  check(new Set(counts).size===1, 'same small creation count on each update');
  // An unchanged poll must not traverse the completed-command array.
  const entries = task.completed;
  task.completed = new Proxy(entries, {get(target,key) {
    if (['filter','find','slice','some',Symbol.iterator].includes(key)) throw Error('history scan during folded poll');
    return Reflect.get(target,key);
  }});
  for (let i=0;i<3;i++) { created=0; renderCard(); check(created===counts[0], 'unchanged poll creates no command rows'); }
  task.completed=entries;
  append(6,'Do');
  task.block_origins.next={step:6,block:'Wait'};
  const proposal={call_id:'next',tool:{name:'exec',arguments:{command:'sleep 240'}}};
  const inspecting='inspecting the recorded job; collection may wait for completion; an active collection must finish or be interrupted before Resume';
  const waiting='recorded job is running; Resume inspects it again';
  // Compare every visible element below each area, including the outer heading, help and controls.
  // Status text itself may wrap inside its reserved area. No scroll anchoring can mask these document coordinates.
  const positionsBelow = area => {
    const bottom=area.getBoundingClientRect().bottom;
    return [...document.querySelectorAll('body *')].filter(node =>
      !node.closest('[data-task-status]') && node.getClientRects().length &&
      node.getBoundingClientRect().height && node.getBoundingClientRect().top>=bottom
    ).map(node => ({tag:node.tagName,id:node.id,top:node.getBoundingClientRect().top+scrollY,bottom:node.getBoundingClientRect().bottom+scrollY}));
  };
  const layout = () => ({belowProgress:positionsBelow($('progress')),belowStatus:positionsBelow(card().querySelector('[data-task-status]'))});
  task.proposal=proposal; renderCard();
  const cycleBase=layout();
  const cycleErrors=[];
  const cycle = (label, update) => {
    update(); renderCard();
    const setup=document.querySelector('[data-progress-step="setup"]');
    if (setup?.dataset.progressState!=='current' || !setup.querySelector('[data-progress-line]')?.textContent.startsWith('Step 6:') || setup.querySelectorAll('[data-progress-strip] > span').length!==12) cycleErrors.push(label+': setup row lost its step or strip');
    const actual=layout();
    for (const key of Object.keys(cycleBase)) if (JSON.stringify(actual[key])!==JSON.stringify(cycleBase[key])) cycleErrors.push(label+': '+key+' moved');
    if (task.pause_reason && !card().querySelector('[data-task-status]').textContent.includes(plainPause(task.pause_reason))) cycleErrors.push(label+': running reason is outside the status area');
  };
  cycle('proposal',()=>{});
  cycle('pending',()=>{task.status='waiting';task.pending={call:86,job:'job-86'};});
  cycle('Inspect',()=>{task.pause_reason=inspecting;});
  cycle('Wait',()=>{task.pause_reason=waiting;});
  cycle('Inspect again',()=>{task.pause_reason=inspecting;});
  cycle('settle',()=>{append(6,'Wait');task.status='running';task.proposal=null;task.pending=null;delete task.pause_reason;});
  cycle('model read',()=>{task.proposal={call_id:'read',tool:{name:'exec',arguments:{command:'true'}}};});
  cycle('read settled',()=>{append(undefined,undefined);delete task.block_origins[task.completed.at(-1)[0]];task.proposal=null;});
  cycle('next proposal',()=>{task.proposal=proposal;});
  check(!cycleErrors.length, 'full Wait cycle at '+expectedWidth+'px: '+cycleErrors.join('; '));
  const sameText=card().querySelector('[data-task-status]').textContent;
  renderCard(); check(card().querySelector('[data-task-status]').textContent===sameText, 'still-running poll has identical text');
  check(card().querySelector('[data-task-status]').textContent.includes('Step 6 of 12'), 'current playbook step');
  const recoveryErrors=[];
  const recovery = (label, update, expected) => {
    update(); renderCard();
    const top=document.querySelector('[data-progress-step="setup"] [data-progress-line]').textContent;
    const current=card().querySelector('[data-task-status] p').textContent;
    if (!top.startsWith(expected==='recovery' ? 'Fixing a problem.' : expected==='numbered' ? 'Step 6:' : 'The AI is working;')) recoveryErrors.push(label+': top progress: '+top);
    if (!current.startsWith(expected==='recovery' ? 'Fixing a problem · ' : expected==='numbered' ? 'Step 6 of 12 · ' : `${taskProgress(task).ran} commands run`)) recoveryErrors.push(label+': card progress: '+current);
  };
  task.block_origins.recovery={step:0,block:'R2'};
  const recoveryProposal={call_id:'recovery',tool:{name:'exec',arguments:{command:'true # recovery'}}};
  recovery('R2 proposal',()=>{task.proposal=recoveryProposal;},'recovery');
  recovery('R2 pending',()=>{task.status='waiting';task.pending={call:87,job:'recovery'};},'recovery');
  recovery('R2 settled',()=>{append(0,'R2');task.status='running';task.proposal=null;task.pending=null;},'recovery');
  recovery('R2 inference gap',()=>{},'recovery');
  recovery('unlabelled read after R2',()=>{append(undefined,undefined);delete task.block_origins[task.completed.at(-1)[0]];},'recovery');
  // Step zero alone is not the recovery label.
  task.block_origins.other={step:0,block:'Do'};
  recovery('non-R2 proposal',()=>{task.proposal={...recoveryProposal,call_id:'other'};},'plain');
  recovery('R2 gap after non-R2 proposal',()=>{task.proposal=null;},'recovery');
  recovery('numbered proposal after R2',()=>{task.proposal=proposal;},'numbered');
  recovery('numbered pending after R2',()=>{task.status='waiting';task.pending={call:88,job:'next'};},'numbered');
  recovery('numbered settled after R2',()=>{append(6,'Wait');task.status='running';task.proposal=null;task.pending=null;},'numbered');
  recovery('numbered inference gap',()=>{},'numbered');
  check(!recoveryErrors.length, 'recovery cycle at '+expectedWidth+'px: '+recoveryErrors.join('; '));
  task.status='running'; task.proposal=null; task.pending=null;
  append(6,'Do',7); task.status='paused'; task.pause_reason='The build failed.'; renderCard();
  check(rows().some(s=>s.startsWith('Failed: step 6,')&&s.includes('failed with code 7')), 'stopped failure visible folded');
  check([...card().querySelectorAll(':scope > p')].some(p=>p.textContent==='The build failed.'), 'real pause keeps its visible reason');
  append(6,'Wait',4); append(6,'Check'); task.status='running'; delete task.pause_reason; renderCard();
  check(rows().includes('2 commands failed; the AI went on.'), 'continued failures visible folded');
  task.completed.push(['key', {name:'request_ai_key',arguments:{application:'Hermes Agent'}}, {content:{status:'created',limit_usd:0.25}}]);
  renderCard(); check(card().querySelectorAll('[data-ai-key-created]').length===1, 'key outcome marker exists while folded');
  check([...card().querySelectorAll('details span')].some(n=>n.textContent.startsWith('Created an AI key for Hermes Agent')), 'key note stays one tap away');
  task.completed.push(['answer',{name:'ask_operator',arguments:{}},{answer:'Later'}]);
  renderCard();
  check([...card().querySelectorAll(':scope > p')].filter(p=>p.textContent==='Answered: Later.').length===1, 'question numbering preserved folded');
  // Exercise the real page dispatcher and button handlers as well as direct report updates.
  button('Show commands').click();
  check(rows().some(s=>s==='Ran: step 6, let the agent install more later (failed with code 7)'), 'original raw line text');
  check(card().querySelectorAll('[data-ai-key-created]').length===1, 'no duplicate key outcome marker expanded');
  const raw= [...card().querySelectorAll('pre[data-raw-json]')].map(p=>JSON.parse(p.textContent));
  check(raw.filter(v=>v.tool?.name==='exec').length===entries.filter(([,t])=>t.name==='exec').length, 'all raw command records retained');
  renderCard(); check(button('Hide commands'), 'commands choice survives redraw');
  check([...card().querySelectorAll(':scope > p')].filter(p=>p.textContent==='Answered: Later.').length===1, 'question numbering preserved expanded');
  store.tasks.push({...task,id:'task-b',completed:[],block_origins:{}}); renderCard();
  check(document.querySelector('[data-task="task-b"] [data-commands]').textContent==='Show commands', 'commands fold is per card');
  store.tasks.pop();
  button('Hide commands').click();
  button('What if I close this page?').click();
  check(rows().includes('Unlock and enter any key the page asks for. Work that can continue picks up then. The task keeps the same session, machine, approvals and limits. If it stays paused, press Resume.'), 'closure disclosure keeps its meaning');
  check(rows().includes('To lock the page, go Back to Home and tap Lock. The work picks up again when you unlock.'), 'the work screen says where Lock is');
  check(card().dataset.replyTools===JSON.stringify(task.reply_tools)&&card().dataset.cycleTimings===JSON.stringify(task.cycle_timings), 'timing and reply attributes preserved');
  check(card().querySelector('p').textContent==='Setting up test machine: working.', 'first paragraph harness status');
  check(rows().includes('10 of 100 AI replies used; 23 of 200 steps used.'), 'harness limit sentence unchanged');
  taskCardChoices.get(task.id).closeHelp=false;
  task.proposal={call_id:'$rerun:retry',tool:{name:'exec',arguments:{command:'true'}}};
  task.pending={call:99,job:'retry'}; renderCard();
  check([...card().querySelectorAll(':scope > p')].some(p=>p.textContent.startsWith('Running again: ')), 'lane reissue detection preserved');
  check(card().querySelector('[data-task-status]').textContent.includes('Running again: '), 'reissued state stays visible');
  task.proposal=null; task.pending=null;
  task.template=null; renderCard();
  check(card().querySelector('[data-task-status] p').textContent===`${taskProgress(task).ran} commands run`, 'other tasks get plain count');
  task.ai_key_renewal=true; renderCard();
  check(!card().querySelector('[data-commands]')&&!card().querySelector('[data-task-status]'), 'renewal remains step names only');
  check(card().querySelector('p').textContent.startsWith("Renewing Hermes's AI key"), 'renewal wording retained');
  task.ai_key_renewal=false; task.template='control-center@1'; task.completed=[]; task.block_origins={};
  append(1,'Do'); renderCard();
  check(card().querySelector('[data-task-status] p').textContent.endsWith('1 command run'), 'singular command count');
  check(rows().includes('Step 1: look at the machine, done. '), 'Step 1 Do is also its check');
  append(1,'Do',7); renderCard();
  check(rows().some(s=>s==='Step 1: look at the machine, failed with code 7. '), 'failed Step 1 Do is not done');
  // After a reload the session waits for the key: the headline says so and the card holds the way to give it.
  task.status='running'; task.pending=null; task.proposal=null; delete task.pause_reason;
  const keyWait='Inference key required for another request; existing job collection remains available.';
  store.sessions[0].readiness_reason=keyWait; store.sessions[0].session_state='waiting'; renderCard();
  check(card().querySelector('p').textContent==='Setting up test machine: waiting for you.', `a task waiting for the key says so: ${card().querySelector('p').textContent}`);
  check(card().querySelector('[data-task-status]').textContent.includes('Enter the AI key again to continue.'), 'the status says what to do');
  check(button('Restore inference access')?.checkVisibility(), 'the restore button is in the card');
  check(document.querySelector('[data-progress-step="setup"] [data-progress-line]')?.textContent.endsWith('. Waiting for you: enter the AI key again below.'), 'the progress row says the same');
  task.pending={call:100,job:'collect'}; task.status='waiting'; renderCard();
  check(card().querySelector('p').textContent==='Setting up test machine: waiting for the machine.' && !button('Restore inference access'), 'a pending command is collected without the key');
  task.pending=null; task.status='running'; store.sessions[0].credit_backed=true; renderCard();
  check(card().querySelector('p').textContent==='Setting up test machine: working.' && !button('Restore inference access'), 'available credit makes its own key');
  delete store.sessions[0].credit_backed; delete store.sessions[0].readiness_reason; store.sessions[0].session_state='active';
  return {nodes:base.nodes, created_per_update:counts[0], commands:entries.filter(([,tool])=>tool.name==='exec').length, status_height:base.status};
}
function checkDemoPage() {
  const check = (ok, label) => { if (!ok) throw Error(label); };
  const sent = [];
  const originalPost = worker.postMessage;
  const originalGeneration = worker.generation;
  worker.postMessage = request => sent.push(request);
  const declaration = {version:1, listeners:{inbound:[],outbound:[]}, services:[],
    key_material:{spendable:false,permitted:[]}, drift_checks:[], required:[], default_credentials:'none'};
  const session = {identity:'requirements-session',session_state:'active',bound_set:['demo-machine'],
    goal:{text:'Install a small service',source:'operator'},standing_modes:[],
    pending_requirements:{candidate:'candidate-a',proposal:{kind:'declaration',machine:'demo-machine',declaration}}};
  const store = {state:'unlocked',seed_backup_stage:'inactive',lifecycle_state:'running',lifecycle_generation:1,
    provider_configuration:{key_set:true,recorded:true},procurement:{phase:'email_verification'},
    setup:[{entry:{machine:'demo-machine',vendor:'provider',product:'small',region:'test',cost:{amount:'100',unit:'sat',period:'month'}},
      class:'single-purpose',answer:'no',access:{},declaration:null}],sessions:[session],tasks:[]};
  const report = () => render(structuredClone(store), true);
  const approval = () => document.querySelector('[data-requirements-decision="approve"]');
  const rejection = () => document.querySelector('[data-requirements-decision="reject"]');
  const decisions = () => sent.filter(request => request.requirements_answer);
  try {
    store.procurement = {};
    report();
    if (document.body.dataset.screen !== 'home') document.getElementById('m4-back').click();
    document.getElementById('m4-add').click();
    document.getElementById('m2-new').click();
    assertMobileLayout();
    const fetchButton = $('provider-catalogue');
    check(!$('step-machine-fold').open && !fetchButton.closest('details') && fetchButton.checkVisibility(),
      'fetch is visible when offers are unavailable and provider options are closed');
    document.getElementById('m4-back').click();
    document.getElementById('m4-back').click();
    document.querySelector('[data-machine-name="demo-machine"]').click();
    const first = approval(), firstReject = rejection();
    const facts = first.closest('[data-requirements-card]');
    check(assertMobileLayout() === 'installing' && facts.checkVisibility()
      && facts.getBoundingClientRect().top < Math.min(innerHeight, $('session-controls').getBoundingClientRect().top),
      'approval facts appear in the first viewport before session logs');
    report();
    check(approval() === first && rejection() === firstReject, 'identical reports keep both requirements button nodes');
    first.click();
    check(first.disabled && firstReject.disabled, 'a press disables both decision controls on the same card');
    first.click(); firstReject.click();
    check(decisions().length === 1, 'repeat presses on the same card before the next report send exactly one decision');
    report();
    check(approval() !== first && rejection() !== firstReject && !approval().disabled && !rejection().disabled,
      'the next identical report rebuilds a pressed card with enabled buttons');
    check(JSON.stringify(decisions()[0]) === JSON.stringify({requirements_answer:{session:session.identity,machine:'demo-machine',candidate:'candidate-a',decision:'approve'}}),
      'the decision names the displayed session, machine and candidate');
    const beforeCandidate = approval();
    session.pending_requirements.candidate = 'candidate-b'; report();
    check(approval() !== beforeCandidate && !approval().disabled, 'a new candidate updates immediately');
    const second = approval();
    session.pending_requirements.proposal.declaration.services = [{name:'demo-service',scope:{kind:'system'},lifecycle:'running-at-delivery'}];
    report();
    check(approval() !== second && approval().closest('[data-requirements-card]').textContent.includes('demo-service must be running'),
      'changed requirements update their text even when the candidate is unchanged');
    second.click();
    check(decisions().length === 1, 'a replaced card cannot send a stale decision');
    rejection().click(); rejection().click(); approval().click();
    check(decisions().length === 2 && decisions()[1].requirements_answer.decision === 'reject', 'Reject also sends once before the next report');
    const pressedReject = rejection(); report();
    check(rejection() !== pressedReject && !approval().disabled && !rejection().disabled,
      'the next identical report also rebuilds a rejected card with enabled buttons');
    session.pending_requirements = null; report();
    check(!approval() && !rejection(), 'a recorded decision removes the requirements controls immediately');
    session.pending_requirements = {candidate:'candidate-c',proposal:{kind:'tighten_class',machine:'demo-machine'}}; report();
    const beforeGeneration = approval();
    worker.generation = 'replacement-generation'; report();
    check(approval() !== beforeGeneration, 'a worker authority change replaces the controls');
    beforeGeneration.click();
    const beforeLifecycle = approval(); store.lifecycle_generation++; report();
    check(approval() !== beforeLifecycle, 'a lifecycle authority change replaces the controls');
    beforeLifecycle.click();
    check(decisions().length === 2, 'retired controls cannot answer in a new authority context');
    // Refusals leave the pending proposal intact; even repeated refusal text must permit another decision.
    store.store_error = 'journal refused'; store.page_error_step = 'task'; report();
    const beforeRefusals = decisions().length;
    for (const attempt of [1, 2]) {
      const refusedApprove = approval(), refusedReject = rejection();
      refusedApprove.click(); refusedApprove.click(); refusedReject.click();
      check(decisions().length === beforeRefusals + attempt && decisions().at(-1).requirements_answer.decision === 'approve',
        `refused Approve ${attempt} sends exactly one decision on its card`);
      report();
      check(approval() !== refusedApprove && rejection() !== refusedReject && !approval().disabled && !rejection().disabled,
        `identical report after refusal ${attempt} gives enabled replacement buttons`);
    }
    rejection().click(); rejection().click(); approval().click();
    check(decisions().length === beforeRefusals + 3
      && JSON.stringify(decisions().at(-1)) === JSON.stringify({requirements_answer:{session:session.identity,machine:'demo-machine',candidate:'candidate-c',decision:'reject'}}),
      'Reject after repeated refused approvals sends exactly one decision for the pending proposal');
    report();
    delete store.store_error; delete store.page_error_step;
    session.session_state = 'ended'; report();
    check(!approval(), 'ending the session removes the requirements controls');
    const setup = store.setup;
    store.setup = [];
    store.setup_offer = [setup[0].entry];
    report();
    check($('setup-approve').checkVisibility() && $('setup-approve').closest('.sticky-cta'),
      'direct setup approval remains visible when its containing section is the focused card');
    assertMobileLayout();
    store.setup = setup;
    delete store.setup_offer;
    session.session_state = 'active'; session.pending_requirements = null;
    const task = {id:'t3-delivery',machine:'demo-machine',start_session:session.identity,status:'complete',goal:session.goal.text,
      requests:1,steps:1,limits:{requests:100,steps:200},verification:[],verdict:'Delivered',
      completed:[['done',{name:'done',arguments:{urls:[{url:'https://app.t3.codes',label:'T3 Code'}]}},{content:{verification_required:true}}]]};
    store.tasks = [task]; report();
    const hint = "If the machine isn't listed in T3 Code yet, pull down to refresh the list.";
    const taskCard = () => document.querySelector('[data-task="t3-delivery"]');
    check(taskCard().textContent.includes(hint) && taskCard().querySelector('[data-delivered-url]').href === 'https://app.t3.codes/',
      'the delivered T3 link includes the exact refresh hint');
    task.completed[0][1].arguments.urls = [{url:'https://service.example',label:'Service'}]; report();
    check(!taskCard().textContent.includes(hint), 'other delivered services keep their wording');
    store.credit = {can_start:true};
    store.poc_configuration = {key_set:true, configuration:{endpoint:'https://inference.example', model:'fixture'}};
    store.sessions = [];
    store.procurement = {machine:'demo-machine',phase:'handed_off'};
    store.poc_targets = [{machine:'demo-machine'}, {machine:'saved-machine',latest_work:{
      status:'complete',verdict:'Delivered (service and TCP checks only)',
    }}];
    report();
    if (document.body.dataset.screen !== 'home') document.getElementById('m4-back').click();
    document.querySelector('[data-machine-name="saved-machine"]').click();
    assertMobileLayout();
    document.getElementById('m2-continue').click();
    assertMobileLayout();
    const checks = () => document.querySelector('[data-progress-step="checks"]').dataset.progressState;
    check(checks() === 'done', 'selected machine keeps its result outside the recent task window');
    document.getElementById('m4-open-server').click();
    document.querySelector('[data-maintenance="repair"]').click();
    // A server with verified tools is offered a restore point first; this plan goes on without one.
    document.getElementById('m11-approve-skip').click();
    check(checks() === 'todo', 'a fresh repair plan does not reuse the selected machine’s old result');
    document.getElementById('m4-back').click();
    document.getElementById('m4-back').click();
    document.querySelector('[data-machine-name="saved-machine"]').click();
    const start = () => document.querySelector('[data-work-machine="saved-machine"] [data-m2-start]').click();
    start();
    check(sent.at(-1).poc_bind?.machine === 'saved-machine', 'the canonical Start posts the selected machine');
    store.error = 'Start refused';
    report();
    check(assertMobileLayout() === 'installing' && checks() === 'todo',
      'a requested start without a matching session cannot show an earlier Delivered verdict');
    delete store.error;
    start();
    const current = {...task, id:'current', start_session:'accepted-start', verdict:undefined, status:'running'};
    store.sessions = [{...session, identity:current.start_session, bound_set:['saved-machine']}];
    current.machine = 'saved-machine';
    store.tasks = [current];
    report();
    delete store.poc_configuration;
    report();
    document.getElementById('m4-restore-inference').click();
    report();
    check(document.getElementById('m4-credit-note').textContent.includes('own API key'),
      'BYO restore names the key needed for the open session');
    document.getElementById('m4-credit-continue').click();
    check(assertMobileLayout() === 'installing' && checks() === 'todo', 'Back to setup returns to installing');
    document.getElementById('m4-restore-inference').click();
    document.getElementById('m4-back').click();
    check(assertMobileLayout() === 'installing' && checks() === 'todo', 'back from inference returns to the same unfinished session');
    current.status = 'complete';
    current.verdict = 'Delivered (service and TCP checks only)';
    store.sessions[0].session_state = 'ended';
    report();
    check(assertMobileLayout() === 'ready' && checks() === 'done', 'only the accepted start can supply its Ready verdict');
    store.state = 'locked'; report();
    check(!approval(), 'locking leaves no requirements controls');
    store.state = 'unlocked';
    store.procurement = {machine:'rented-new',phase:'handed_off'};
    store.poc_targets = [{machine:'rented-new'}, {machine:'paired-new'}];
    store.credit = {can_start:false};
    delete store.poc_configuration;
    store.tasks = [];
    report();
    document.querySelector('[data-machine-name="rented-new"]').click();
    document.getElementById('m2-continue').click();
    check(assertMobileLayout() === 'installing', 'a purchased server resumes the standard setup from the list, with no credit step');
    // Written instructions make it the AI's work, which needs credit first.
    store.procurement = {machine:'rented-new',phase:'payment_readiness',vm_id:7,payment:{id:8,vm_id:7,is_paid:false,
      expires:new Date(Date.now() + 900000).toISOString(),amount:100000,tax:0,processing_fee:0,currency:'BTC',data:{lightning:'lnbc1000synthetic'}}};
    report();
    document.getElementById('m4-back').click();
    document.querySelector('[data-machine-name="rented-new"]').click();
    document.getElementById('m2-custom-goal').value = 'Also set the time zone.';
    store.procurement = {machine:'rented-new',phase:'handed_off'};
    report();
    check(assertMobileLayout() === 'ai-credit', 'a purchased server with written instructions waits for credit');
    const expiry = Math.floor(Date.now() / 1000) + 60;
    store.credit = {account:true, can_start:false, invoices:[{
      id:'pending', outcome:'pending', amount_sat:1000, bolt11:'lnbc1fixtureinvoice', expires_at:expiry,
    }]};
    report();
    const creditInvoice = $('credit-invoices');
    const payable = () => creditInvoice.querySelector('.invoice-qr, a[href^="lightning:"], [aria-label="Copy invoice"]');
    check(payable()?.checkVisibility(), 'live credit invoice offers payment');
    assertMobileLayout();
    store.credit.invoices[0].bolt11 = 'lnbc20u1fixtureinvoice';
    report();
    check(!payable() && creditInvoice.textContent.includes('You approved 1,000 sat.'),
      'an invoice for 2,000 sats cannot be paid from the page after approving 1,000 sats');
    store.credit.invoices[0].bolt11 = 'lnbc10u1fixtureinvoice';
    report();
    check(payable()?.checkVisibility(), 'an invoice with the approved amount is payable');
    const now = Date.now;
    try {
      Date.now = () => expiry * 1000;
      tickInvoices();
      check(!payable() && $('credit-check').closest('.sticky-cta'), 'the deadline removes the QR and promotes checking');
      report();
      check(!payable() && creditInvoice.textContent.includes('Invoice expired'), 'an expired invoice reopens with its reason');
      assertMobileLayout();
    } finally { Date.now = now; }
    store.credit = {account:true, can_start:false, balance:null, invoices:[{
      id:'paid-unread', outcome:'paid', amount_sat:800, bolt11:'lnbc8u1fixture', expires_at:expiry,
    }]};
    report();
    check(document.getElementById('m4-credit-note').textContent.includes('Previous payment recorded')
      && document.getElementById('m4-credit-continue').hidden,
      'paid invoice with unread balance explains to tap Check now');
    delete store.credit.invoices;
    document.getElementById('m4-back').click();
    document.querySelector('[data-machine-name="paired-new"]').click();
    document.getElementById('m2-continue').click();
    check(assertMobileLayout() === 'installing', 'a paired server resumes the standard setup without an AI');
    document.getElementById('m4-back').click();
    document.querySelector('[data-machine-name="paired-new"]').click();
    // Work for an AI asks for one on the gate, then goes on.
    document.querySelector('[data-maintenance="repair"]').click();
    check(assertMobileLayout() === 'ai-gate', 'a paired server without an AI gets the AI gate for a repair');
    document.getElementById('m4-back').click();
    check(assertMobileLayout() === 'machine-detail', 'the gate goes back to the server it was opened for');
    document.getElementById('m4-back').click();
    store.procurement = {machine:'quote-pending',phase:'initial_invoice'};
    report();
    document.querySelector('[data-machine-name="quote-pending"]').click();
    check(assertMobileLayout() === 'rent-pay' && $('provider-resume').checkVisibility() && !$('provider-resume').disabled
      && $('provider-invoice').hidden, 'a purchase awaiting its quote offers one safe retry');
    document.getElementById('m4-back').click();
    return {requirements:'passed',fetch:'passed',t3_hint:'passed',decisions:decisions().length};
  } finally {
    worker.postMessage = originalPost;
    worker.generation = originalGeneration;
  }
}
// Recipe goals and tool proof are pure functions of the UI modules; checked once per width.
function checkPauseWording() {
  const check = (ok, label) => { if (!ok) throw Error(label); };
  const fallback = plainPause('an internal reason; with detail');
  check(plainPause('Installation declaration rejected; Resume to request another proposal.').startsWith('You rejected'), 'a reject names the user\'s choice');
  check(plainPause('Handed over with findings') !== fallback, 'handover findings get their own sentence');
  check(plainPause('Findings unknown until a complete re-check').includes('Prepare complete re-check'), 'incomplete verification names its next action');
  // The reason the task loop saves when a launch found the server's disk full (poc_launch_refused_by_a_full_disk).
  const missing = 'Checked the machine at 2026-12-20T20:04:02.000Z: it has no record of this command. collection could not confirm whether the command reached the machine; Resume will check again without running it twice for pending call 7 job ' + 'a'.repeat(48) + '; pending identity retained';
  check(plainPause(missing).startsWith('Checked the machine at'), 'a missing record alone keeps its own sentence');
  const full = plainPause(missing + ' The server reported: No space left on device.');
  check(full.startsWith('Your server’s disk is full.') && /Free some space/.test(full) && /Resume/.test(full), `a full disk is named: ${full}`);
  return 'passed';
}
function checkRecipes() {
  const check = (ok, label) => { if (!ok) throw Error(label); };
  const chosen = tools.filter(tool => tool.id !== 'openclaw');
  const bundle = goalText('bundle', chosen, 'Keep the current service settings.');
  check(bundle.startsWith('Install and configure these selected tools on this machine: Hermes, Claude Code, Codex, Antigravity, T3 Code. Configure Hermes as the default mobile assistant.'), 'bundle goal prefix');
  check(bundle.endsWith('\n\nAdditional instructions: Keep the current service settings.'), 'additional instructions come last');
  for (const item of recipes) {
    const selected = chosen.some(tool => tool.id === item.id);
    check(bundle.includes(item.install) === selected && item.checks.every(command => bundle.includes(command) === selected),
      `bundle recipe for ${item.id} only when selected`);
    check(item.preserve.length > 0 && item.docs.startsWith('https://'), `recipe ${item.id} names data and source`);
  }
  check(bundle.includes('hermes.service') && !bundle.includes('openclaw.service'), 'service units follow the selection');
  check(/copy it to a timestamped backup/.test(bundle) && /Ask the operator before any sign-in, API key/.test(bundle), 'backup and approval rules');
  check(/FILE\.bak-YYYYMMDDTHHMMSSZ/.test(bundle) && /restore that backup/.test(bundle) && /never replaces user settings, keys or state/.test(bundle), 'rollback and re-run rules');
  check(distros.map(distro => distro.id).join() === 'debian,ubuntu,arch', 'distribution profiles');
  const repair = goalText('repair', chosen, 'ignored');
  for (const goal of [bundle, repair, goalText('manage', chosen, '')]) {
    check(goal.includes('Read /etc/os-release first') && distros.every(distro => goal.includes(`${distro.name} (${distro.hint}): prerequisites with ${distro.prereqs}`)),
      'changing goals carry every distribution profile');
  }
  check(bundle.includes('hermes, claude, agy, t3 in the login user’s ~/.local/bin') && /daemon-reload/.test(bundle), 'PATH and unit wiring follow the selection');
  check(bundle.includes('use absolute executable paths for non-login shells') && !bundle.includes('/usr/local/bin'), 'user-owned binaries stay off the system PATH');
  check(!bundle.includes('pacman --noconfirm -Sy') && bundle.includes('ask before a full pacman -Syu upgrade'), 'Arch avoids partial upgrades');
  check(bundle.includes('--prefix "$HOME/.local"') && bundle.includes('to npm install -g'), 'npm installs have a login-writable fallback');
  const claude = goalText('bundle', [{id:'claude-code', name:'Claude Code'}], '');
  check(!/daemon-reload|nodejs|nodesource/.test(claude), 'a CLI without npm or a service needs neither Node nor units');
  check(repair.startsWith('Diagnose broken services or configuration') && /approve the exact change/.test(repair) && /Leave healthy services/.test(repair), 'repair prefix');
  check(repair.includes('hermes.service') && !repair.includes('openclaw.service') && !repair.includes('ignored'), 'repair compares the verified tools only and drops extra');
  const health = goalText('health', [], 'ignored');
  check(health.startsWith('Check this machine’s health using only read-only commands') && health.includes('agy --version') &&
    !/install with|pacman|apt-get/.test(health) && health.includes('/etc/os-release') && !health.includes('ignored') &&
    health.includes('claude doctor (advisory only)'), 'health runs read-only recipe checks');
  check(goalText('manage', chosen, '').startsWith('Review these tools already on this machine: Hermes, Claude Code'), 'manage prefix');

  const passed = task => task.passed;
  const exec = (command, exit, stdout, machine = 'm') => ['c', {name:'exec', arguments:{machine, command}}, {content:{exit_status:exit, stdout}}];
  const running = (name, value) => [{kind:'running', service:{name}}, {observation:{kind:'running', value}}];
  const task = (passedChecks, reads, completed, verdict = 'Delivered (service and TCP checks only)') => ({
    machine:'m', verdict, passed:passedChecks, read_plan:reads.map(([read]) => read), verification:reads.map(([, seen]) => seen), completed});
  const ids = tasks => provenTools(tasks, passed).map(tool => `${tool.id}:${tool.how}`).join(',');
  const installed = task(true, [running('hermes', true), running('openclaw.service', true)], [
    exec('claude --version', 0, '2.0.14 (Claude Code)'), exec('codex --version', 1, ''),
    exec('sudo -n -H -u farseed /home/farseed/.local/bin/agy --version 2>&1', 0, 'agy 1.2.0'), exec('echo codex --version', 0, '9.9.9'),
    exec('codex --version', 0, 'codex-cli 0.46.0', 'other')]);
  check(ids([installed]) === 'hermes:service,openclaw:service,claude-code:cli,antigravity:cli', `proof from services and version checks: ${ids([installed])}`);
  const cliOnly = task(true, [running('hermes', true)], [exec('hermes --version', 0, 'hermes 0.9.0')]);
  cliOnly.verification[0].observation = null;
  check(ids([cliOnly]) === 'hermes:cli', 'a running check without evidence cannot turn a version into service proof');
  const broken = task(false, [running('hermes', false)], [exec('claude --version', 127, '')], 'Handed over with findings');
  check(ids([broken, installed]) === 'openclaw:service,antigravity:cli', 'a newer failed check withdraws the proof');
  check(ids([task(false, [], [exec('codex --version', 0, 'codex-cli 0.46.0')], 'Handed over with findings')]) === '', 'unverified tasks prove nothing');
  check(ids([{...installed, verdict:undefined}]) === '', 'unfinished tasks prove nothing');
  check(ids([task(true, [], [exec('claude doctor', 1, '')]), installed]).includes('claude-code:cli'), 'a failed doctor check does not hide an install');
  // A failed check withdraws its own tool only; the newest result in the task decides.
  const states = tasks => toolStates(tasks, passed).map(tool => tool.how ?? '-').join(' ');
  const findings = (...completed) => task(false, [], completed, 'Handed over with findings');
  const healthy = task(true, [running('hermes', true), running('openclaw', true)],
    ['claude', 'codex', 'agy'].map(name => exec(`${name} --version`, 0, '1.2.3')));
  for (const [label, seen, want] of [
    ['missing binary', findings(exec('sudo -H -u farseed /home/farseed/.local/bin/agy --version', 1, ''), exec('codex --version', 0, '1.2.3')), 'service service cli cli failed -'],
    ['failed config check', findings(exec('sudo -n -u farseed -H /home/farseed/.local/bin/hermes config check', 1, '')), 'failed service cli cli cli -'],
    ['inactive unit', findings(exec('systemctl is-active openclaw.service', 3, 'inactive')), 'service failed cli cli cli -'],
    ['missing binary behind a running service', task(false, [running('openclaw', true)], [exec('openclaw --version', 127, '')]), 'service failed cli cli cli -'],
    ['check repeated after its repair', findings(exec('hermes config check', 1, ''), exec('hermes config check', 0, 'ok')), 'service service cli cli cli -'],
    ['another command', findings(exec('sudo -u farseed -H sh -c "codex --version"', 1, '')), 'service service cli cli cli -'],
  ]) check(states([seen, healthy]) === want, `${label}: ${states([seen, healthy])}`);
  check(states([]) === '- - - - - -', 'no work proves nothing');
  const cannotRun = {standard_setup: {unsupported: [{id: 'codex'}]}};
  check(states([findings(exec('codex --version', 127, '')), cannotRun]) === '- - - unsupported - -', 'a tool the server cannot run has not failed later');
  check(states([findings(exec('codex --version', 127, ''))]) === '- - - - - -', 'a tool that was never installed has not failed');
  return 'passed';
}
const directory = await mkdtemp(join(tmpdir(), 'quietprog-card-'));
const browser = await launchBrowser(directory);
try {
  // A file URL, stubbed fetch and Worker, and disabled browser networking keep this check offline.
  const script = `window.addEventListener('securitypolicyviolation', () => console.error('CSP violation'));
  window.addEventListener('DOMContentLoaded', () => {
    let tickInvoices;
    globalThis.setInterval=callback=>{tickInvoices=callback;return 0;};
    globalThis.Worker=class {postMessage(){}}; globalThis.fetch=async()=>({ok:false});
    ${workspace}
${prefix}
const worker=firstWorker;
    ${checkCard.toString()}
${checkDemoPage.toString()}
${checkRecipes.toString()}
${checkPauseWording.toString()}
${assertMobileLayout.toString()}
    globalThis.runQuietCardCheck=width=>({...checkCard(width),demo:checkDemoPage(),recipes:checkRecipes(),pauses:checkPauseWording(),layout:assertMobileLayout()});
  });`;
  const url = await writePage(directory, sources);
  const failures = [];
  for (const width of [320, 390, 430]) {
    const page = await browser.open({url, script, width});
    try {
      const result = await page.afterLoad(`runQuietCardCheck(${width})`);
      if (result?.error) failures.push({width, error: result.error});
      if (page.issues.length) failures.push({width, issues: page.issues});
      console.log(JSON.stringify({width, ...result}));
    } finally {
      await page.close();
    }
  }
  assert.deepEqual(failures, [], JSON.stringify(failures));
} finally {
  await browser.close();
  await rm(directory, {recursive: true, force: true, maxRetries: 5});
}
