import {fixtureInvoice} from './lightning-fixture.mjs';
import {phoneSnapshot} from './layout-page.mjs';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {edgeCases, edgePaidInvoices, edgeSession, edgeFocusPending} from './edges-page.mjs';
import {enrollFixture} from './enroll-fixture.mjs';
export const creditCases = ['credit-restart-history','credit-approval-mint','credit-funding','credit-expiry','credit-failures','credit-key','credit-lock','credit-reload','credit-loss','credit-defaults','credit-defaults-invalid','credit-defaults-missing','credit-control-account','credit-control-key','credit-control-name','credit-lifecycle','credit-refusals','credit-account-write','credit-double-press','credit-late-lock','credit-late-end','credit-poll-bounds','credit-defaults-directory','credit-defaults-late','credit-mint-pause','credit-existing-balance','credit-defaults-urls','credit-defaults-relay','credit-defaults-overlap','credit-new-balance-failure','credit-resolved-history','credit-goal-drafts','credit-refresh-contention','credit-ensure-contention','credit-balance-loss-refresh','credit-balance-loss-mint',...['collection','verification'].flatMap(phase=>['refused','lost','wrong-cap'].map(mode=>`credit-mint-${phase}-${mode}`))];
creditCases.push('credit-stop-during-mint','credit-byo-wake','credit-configure-admitted',...edgeCases);
export const creditId = 'synthetic-credit-identity-482700';
export const defaultKey = 'synthetic-default-credential-482700';
// standIn: the credit stand-in of `scripts/reproduce-local.sh serve --credit`. The page is not
// instrumented there, so no journal evidence header is required; each invoice keeps its own status
// (New, Settled once `settle` marks it, Expired after its expiry); and a key mint answers the limits
// the page asked for, a session key or an AI key, instead of the fixed cap the scenarios assert.
export function fixtureCredit({standIn = false} = {}) {
 const settled = new Map();
 // Marks the newest unexpired unpaid invoice paid in full and credits its sats at the given rate.
 const settle = usdPerSat => {
  const now = Math.floor(Date.now() / 1000);
  const invoice = state.invoices.findLast(i => !settled.has(i.invoice_id) && now <= i.expires_at);
  if (!invoice) return null;
  settled.set(invoice.invoice_id, invoice.amount / 1e8);
  state.balance = Math.round((state.balance + invoice.amount * usdPerSat) * 1e6) / 1e6;
  return invoice;
 };
 const state={balance:0,accountCalls:0,invoiceCalls:0,statusCalls:0,mintCalls:0,listCalls:0,deletes:[],requests:[],invoices:[],keys:[],status:'New',amountPaid:0,mode:'normal',mintMode:'normal',delay:0,onMint:null,orderingFailures:[],defaultsPaths:[],releaseDefaults:null};
 const handler=async(req,res,path)=>{
  if(!path.startsWith('/credit/'))return false;
  const chunks=[];for await(const chunk of req)chunks.push(chunk);
  const raw=Buffer.concat(chunks).toString(),body=raw?JSON.parse(raw):null;
  const route=path.slice('/credit'.length),method=req.method;
  const evidence=req.headers['x-fixture-credit-evidence']?JSON.parse(req.headers['x-fixture-credit-evidence']):null;
  state.requests.push({route,method,evidence,at:Date.now()});
  res.setHeader('Content-Type','application/json');
  const answer=(code,value)=>res.writeHead(code).end(JSON.stringify(value));
  if(route.startsWith('/api/v1/')) {
   assert.equal(method,'GET');
   const region={id:1,name:'Fixture region',country_code:'IE',company_id:1};
   const cost={id:1,name:'Monthly',currency:'BTC',amount:1000000,other_price:[],interval_amount:1,interval_type:'month'};
   if(route==='/api/v1/vm/templates')answer(200,{data:{templates:[{limits:{},id:1,name:'Small fixture',created:'2026-01-01T00:00:00Z',cpu:1,memory:1073741824,disk_size:10737418240,disk_type:'ssd',disk_interface:'scsi',cpu_arch:'x86_64',cpu_mfg:'amd',cpu_features:['AVX2','AES'],cost_plan:cost,region}],custom_template:[]}});
   else if(route==='/api/v1/image')answer(200,{data:[{id:3,distribution:'archlinux',flavour:'base',version:'rolling',release_date:'2026-10-01T00:00:00Z',cpu_arch:'x86_64',default_username:'arch',encrypted:false,popularity:0.1}]});
   else throw Error('unexpected provider fixture route '+route);
   return true;
  }
  if(route==='/accounts/create'){
   assert.equal(method,'POST');assert.equal(raw,'');assert.equal(req.headers.authorization,undefined);state.accountCalls++;
   if(state.mode==='account-fail'){answer(503,{error:'private-prefix'});return true;}
   if(state.mode==='account-lost'){res.destroy();return true;}
   if(state.delay)await new Promise(resolve=>setTimeout(resolve,state.delay));
   answer(201,{success:true,credit_id:creditId,api_key:defaultKey,balance:0});return true;
  }
  if(route==='/credits/balance'){
   assert.equal(method,'POST');assert.deepEqual(body,{credit_id:creditId});
   if(state.onBalance)await state.onBalance();
   if(state.mode==='balance-lost'){res.destroy();return true;}
   if(state.mode==='balance-badbody'){res.writeHead(200).end('{');return true;}
   if(state.mode==='balance-fail')answer(503,{error:'private-prefix'});else answer(200,{balance:state.balance});return true;
  }
  if(route.startsWith('/topup/'))assert.equal(req.headers.authorization,'Bearer '+defaultKey);
  else assert.equal(req.headers['x-credit-id'],creditId);
  if(route==='/topup/create/btc-lightning'){
   assert.equal(method,'POST');state.invoiceCalls++;assert.equal(body.currency,'SATS');
   if(standIn)assert.ok(Number.isSafeInteger(body.amount)&&body.amount>0,'a whole positive number of sats');
   else{
    assert.equal(evidence?.account_records,1,'account record committed before invoice dispatch');
    assert.equal(evidence?.account_contains,true,'account pair is already readable before invoice dispatch');
   }
   if(state.mode==='invoice-lost'){res.destroy();return true;}
   if(state.mode==='invoice-fail'){answer(503,{error:'private-prefix'});return true;}
   const now = Math.floor(Date.now()/1000);
   const lifetime = state.invoiceLifetime ?? 120;
   const created = state.mode === 'past-signed-expiry' ? now - lifetime - 1 : now;
   const hash = state.invoiceCalls.toString(16).padStart(64, '0');
   const invoice = {
    invoice_id: 'invoice-' + state.invoiceCalls, amount: body.amount, currency: 'SATS',
    created_at: created, expires_at: now + lifetime,
    lightning_invoice: fixtureInvoice(hash, body.amount * 1000, created, lifetime),
    checkout_url: 'https://checkout.example/unused',
   };
   if(state.mode==='invoice-invalid')invoice.lightning_invoice='lnbc1000invalid';
   state.invoices.push(invoice);answer(201,invoice);return true;
  }
  if(route.startsWith('/topup/status/')){
   assert.equal(method,'GET');state.statusCalls++;
   if(state.mode==='status-fail'){answer(503,{error:'private-prefix'});return true;}
   const invoice=state.invoices.find(i=>route.endsWith('/'+i.invoice_id));assert.ok(invoice);
   const value={...invoice,status:state.status,amount_paid:state.amountPaid,amount_due:0.00001,payment_method:'btc-lightning'};
   if(standIn){
    const paid=settled.get(invoice.invoice_id);
    Object.assign(value,{status:paid!==undefined?'Settled':Math.floor(Date.now()/1000)>invoice.expires_at?'Expired':'New',
     amount_paid:paid??0,amount_due:paid!==undefined?0:invoice.amount/1e8});
   }
   if(state.mode==='mismatch')value.invoice_id='unrelated-invoice';
   if(state.mode==='missing-paid')delete value.amount_paid;
   if(state.mode==='malformed-paid')value.amount_paid='0';
   answer(200,value);return true;
  }
  if(state.keyListPages && (route==='/keys?include_disabled=true'||route.startsWith('/keys?include_disabled=true&cursor='))){
   assert.equal(method,'GET');state.listCalls++;
   const page=state.keyListPages.get(route);
   if(page)answer(200,{status:'success',...page});else answer(503,{error:'fixture list page unavailable'});
   return true;
  }
  if(route==='/keys?include_disabled=true'){
   assert.equal(method,'GET');state.listCalls++;answer(200,{status:'success',data:state.keys.map(({api_key,...publicFields})=>publicFields)});return true;
  }
  if(route.startsWith('/keys/')){
   assert.equal(method,'DELETE');state.deletes.push(route.slice(6));
   if(state.onDelete)await state.onDelete(route.slice(6));
   const key=state.keys.find(k=>k._id===route.slice(6));
   if(standIn){
    if(!key){answer(404,{status:'error',message:'Key not found'});return true;}
    key.deleted_at??=new Date().toISOString();answer(200,{status:'success',message:'Key deleted'});return true;
   }
   if(key)key.deleted_at='2026-11-10T00:00:00Z';
   answer(state.mintMode==='revoke-fail'?503:200,{status:'success',message:'Key deleted'});return true;
  }
  if(route==='/keys'){
   assert.equal(method,'POST');state.mintCalls++;
   if(standIn){
    // The two key forms the page asks for: a session key (a cap and an expiry within a day) and an
    // AI key (a cap renewed monthly, no expiry). The answer repeats the requested limits.
    assert.equal(typeof body.name,'string');assert.ok(body.name.length>0&&body.name.length<=64);
    assert.ok(Number.isFinite(body.usage_limit_usd)&&body.usage_limit_usd>0);
    const reset=body.reset_period??null,expiry=body.expire_at??null;
    if(reset===null){
     assert.equal(typeof expiry,'string');
     const ahead=Date.parse(expiry)-Date.now();assert.ok(ahead>0&&ahead<=86400000+60000,'a session key expires within a day');
    }else{assert.equal(reset,'monthly');assert.equal(expiry,null);}
    const key={_id:'key-'+state.mintCalls,name:body.name,api_key:'synthetic-session-credential-'+state.mintCalls+'-482700',created_at:new Date().toISOString(),usage_limit_usd:body.usage_limit_usd,reset_period:reset,expire_at:expiry,deleted_at:null};
    state.keys.push(key);
    answer(201,{status:'success',data:key});return true;
   }
   if(!evidence?.mint_names?.includes(body.name))state.orderingFailures.push('mint name was not committed before request');
   const cap=state.mintCap??0.25;
   assert.equal(body.usage_limit_usd,cap);assert.equal(body.name.length,25);
   assert.ok(Math.abs(Date.parse(body.expire_at)-(state.clockMs??Date.now())-86400000)<5000);
   if(state.mintMode==='refused'){answer(403,{error:'private-prefix'});return true;}
   const key={_id:'key-'+state.mintCalls,name:body.name,api_key:'synthetic-session-credential-'+state.mintCalls+'-482700',created_at:new Date().toISOString(),usage_limit_usd:cap,reset_period:null,expire_at:body.expire_at,deleted_at:null};
   state.keys.push(key);
   if(state.onMint)await state.onMint(key);
   if(state.mintMode==='lost'){res.writeHead(201);res.write('{"status":');await new Promise(r=>setTimeout(r,25));res.destroy();return true;}
   if(state.mintMode==='wrong-cap')key.usage_limit_usd=0.5;
   if(state.mintMode==='wrong-expiry')key.expire_at=new Date(Date.parse(key.expire_at)+61000).toISOString();
   if(state.mintMode==='reset')key.reset_period='daily';
   if(state.mintMode==='missing-cap')delete key.usage_limit_usd;
   if(state.delay)await new Promise(resolve=>setTimeout(resolve,state.delay));
   answer(201,{status:'success',data:key});return true;
  }
  throw Error('unexpected credit fixture request '+method+' '+route);
 };
 return {state,handler,settle,isSettled:id=>settled.has(id)};
}

function assertRetainedTaskAfterEnd(report, original) {
 assert.deepEqual(report.tasks.find(task=>task.id===original.id),{...original,session_ended:true},
  'historical completed task keeps its facts after End');
}

function assertRetainedTaskHistoryAfterEnd(report, original, detail, session) {
 const summary=report.tasks.find(task=>task.id===original.id);
 assert.equal(summary?.summary,true,'the older task is retained as a summary');
 assert.ok(!Object.hasOwn(summary,'requests'),'the report leaves full facts in protected task detail');
 const summaryFields=['id','machine','start_session','status','goal','revision','pause_reason','verdict'];
 for(const field of summaryFields)assert.deepEqual(summary[field],original[field],`retained summary ${field}`);
 assert.ok(detail && !detail.summary,'protected task detail carries the full task');
 for(const field of [...summaryFields,'requests','steps','completed','pending','checks','verification']){
  assert.ok(Object.hasOwn(detail,field),`protected task detail carries ${field}`);
  assert.deepEqual(detail[field],original[field],`protected task detail keeps ${field}`);
 }
 assert.equal(session?.identity,original.start_session,'protected history keeps the original session');
 assert.equal(session.session_state,'ended','the original session is ended');
 assert.deepEqual(session.bound_set,[original.machine],'the original session belongs to this machine');
}

export async function verifyCreditRestartHistory({evaluate,message,wait,control},old,session,sends) {
 const report=()=>evaluate('fixtureReports.at(-1)');
 const hasNewTask=`t=>t.machine===${JSON.stringify(old.machine)}&&t.start_session!==${JSON.stringify(session)}`;
 const startReport=await wait(`fixtureReports.find(r=>r.tasks?.some(${hasNewTask}))`);
 const current=startReport.tasks.find(t=>t.machine===old.machine&&t.start_session!==session);
 assert.ok(current,'the second Start admits a new task');
 assert.notEqual(current.status,'complete','the first Start report precedes the second completion');

 assertRetainedTaskAfterEnd(startReport,old);
 assert.deepEqual(await evaluate('fixtureEvents.filter(e=>e.fixture_start_order).at(-1).fixture_start_order'),[session,current.start_session],'fixture deterministically places ended history first');
 const startsRun=[{session},{session:current.start_session}];
 assert.deepEqual(await evaluate('fixtureEvents.filter(e=>e.fixture_start_run).map(e=>e.fixture_start_run)'),startsRun,'each successful Start continues only its own task');
 assert.ok(!await evaluate("fixtureReports.some(r=>r.store_error?.includes('ended session'))"),'Start never publishes an ended-session refusal');
 await wait(`fixtureReports.at(-1)?.tasks?.find(t=>t.id===${JSON.stringify(current.id)})?.status==='complete'`);
 assert.deepEqual((await report()).tasks.find(t=>t.id===current.id).checks,['ss -H -n -l -t -u']);
 assert.ok(!await evaluate("document.querySelector('[data-requirements-decision=approve]')"),'the approved machine needs no further declaration approval');
 const readDetails=async selection=>{
  const request=randomUUID();
  await message({task_details:{...selection,request}});
  return wait(`fixtureEvents.find(e=>e.task_details?.request===${JSON.stringify(request)})?.task_details`);
 };
 const {task}=await readDetails({id:old.id});
 const {sessions}=await readDetails({machine:old.machine,page:0});
 assertRetainedTaskHistoryAfterEnd(await report(),old,task,sessions.find(row=>row.identity===old.start_session));
 assert.equal((await control({inspect:true})).inference_requests,sends+1);
}

export async function creditProof(c) {
 const {name,info,call,sessionId,evaluate,workerEvaluate,invoke,wait,click,message,hold,point,release,check,control,pageOrigin,credit,inferenceEndpoint}=c;
 const state=credit.state;
 const stopDuringMint=name==='credit-stop-during-mint';
 if(stopDuringMint||name==='credit-byo-wake'||name==='credit-configure-admitted')state.mintCap=1;
 if(name==='edge-leftover-pages')state.mintCap=1;
 if(name.startsWith('edge-focus'))state.invoiceLifetime=600;
 const report=()=>evaluate('fixtureReports.at(-1)');
 const selectedEnd=session=>`fixtureReports.at(-1)?.tasks?.some(task=>task.start_session===${JSON.stringify(session)} && task.session_ended===true)`;
 const request=async(action)=>{
  const count=await evaluate('fixtureEvents.filter(e=>e.fixture_credit_complete).length');await message({credit_request:action});
  await wait(`fixtureEvents.filter(e=>e.fixture_credit_complete).length>${count}`);return report();
 };
 const workerCall=async(method,value)=>workerEvaluate(`(async()=>{const m=await import(new URL('./pkg/tau_web.js',self.location.href).href);return JSON.parse(await m[${JSON.stringify(method)}](${JSON.stringify(value)}));})()`);
 const journal=needle=>workerCall('test_poc_journal',needle);
 const checked=async()=>{
  const before=state.statusCalls;await request({action:'check'});
 assert.ok(state.statusCalls>before || state.mode==='status-fail');return report();
 };
 await call('Page.navigate',{url:pageOrigin+(name==='credit-defaults-directory'?'/nested/index.html':'/')},sessionId);
 if(name!=='credit-defaults-late')await wait("document.querySelector('#tau-store')?.dataset.state==='none'");
 if(name==='credit-defaults-late'){
  for(let n=0;n<100&&!state.releaseDefaults;n++)await new Promise(r=>setTimeout(r,5));assert.equal(typeof state.releaseDefaults,'function');
  await invoke(()=>{for(const [id,value]of [['provider-origin','https://edited.example'],['poc-model','edited-model'],['credit-amount','1400']]){const input=document.querySelector('#tau-'+id);input.value=value;input.dispatchEvent(new Event('input',{bubbles:true}));}});
  await invoke(()=>window.dispatchEvent(new Event('pagehide')));
  await wait('fixtureWorkers.length===2');
  assert.equal(state.accountCalls,0,'waiting for defaults grants no credit authority');
  state.releaseDefaults();await wait("document.querySelector('#tau-defaults-status').textContent.includes('loaded')");
  await wait("document.querySelector('#tau-store')?.dataset.state==='none'");
  assert.deepEqual(await evaluate("['provider-origin','poc-model','credit-amount'].map(k=>document.querySelector('#tau-'+k).value)"),['https://edited.example','edited-model','1400']);
  assert.equal(await evaluate("document.querySelector('#tau-poc-endpoint').value"),'https://credit.example/v1/chat/completions');
  check(true,'late defaults preserve edited fields while filling untouched public configuration');return;
 }
 if(name==='credit-defaults-overlap') {
  const scalar='6a'.repeat(32),raw=Buffer.from(scalar,'hex');
  const forms=[...new Set([raw.toString(),scalar,scalar.toUpperCase(),'6A6a'.repeat(16),
   ...[raw,Buffer.from(scalar)].flatMap(bytes=>[bytes.toString('hex'),bytes.toString('hex').toUpperCase(),bytes.toString('base64'),bytes.toString('base64').replace(/=+$/,''),bytes.toString('base64url')])])];
  const fields=['provider-origin','provider-relay','poc-relay','poc-endpoint','poc-model','credit-amount'];
  const fallback=['','','','','','1000'];
  const {identifier}=await call('Page.addScriptToEvaluateOnNewDocument',{source:`
   window.fixtureDefaultsWrites=0;window.fixtureDefaultsLeaks=0;
   const descriptor=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value');
   Object.defineProperty(HTMLInputElement.prototype,'value',{...descriptor,set(value){
    if(${JSON.stringify(fields.map(id=>'tau-'+id))}.includes(this.id)){
     fixtureDefaultsWrites++;
     if(${JSON.stringify(forms)}.some(form=>String(value).includes(form)))fixtureDefaultsLeaks++;
    }
    descriptor.set.call(this,value);
   }});
  `},sessionId);
  let cases=0;
  for(const form of forms) {
   const overrides=[{model:form},{chat_endpoint:'https://credit.example/'+form},{relay_url:'wss://relay.example/'+form+'/'}];
   if(form.length<=63 && /^[A-Za-z0-9-]+$/.test(form))overrides.push({provider_origin:'https://'+form+'.example'});
   for(const override of overrides) {
    state.defaultsOverride={relay_key:scalar,...override};
    await call('Page.reload',{},sessionId);await wait("document.querySelector('#tau-store')?.dataset.state==='none'");
    const observed=await evaluate(`({writes:fixtureDefaultsWrites,leaks:fixtureDefaultsLeaks,values:${JSON.stringify(fields)}.map(id=>document.querySelector('#tau-'+id).value),text:document.querySelector('#tau-defaults-status').textContent,deployed:fixtureReports.at(-1).provider_configuration.relay_deployed})`);
    assert.equal(observed.leaks,0,'no protected defaults value reaches an input setter, even transiently');
    assert.equal(observed.writes,0,'refused defaults publish none of the public fields');
    assert.deepEqual(observed.values,fallback);
    assert.match(observed.text,/^poc-defaults\.json:/);
    assert.equal(observed.deployed,false);
    cases++;
   }
  }
  await call('Page.removeScriptToEvaluateOnNewDocument',{identifier},sessionId);
  assert.equal(state.accountCalls,0);assert.equal(state.requests.length,0);
  check(cases>=9,'the real defaults loader refuses raw and encoded relay overlap before any public input assignment');return;
 }
 if(name==='credit-defaults-relay') {
  const scalar='35'.repeat(32);
  const cases=[{key:undefined,loaded:true,deployed:false},{key:scalar,loaded:true,deployed:true},
   ...['0'.repeat(64),'f'.repeat(64),'AB'.repeat(32),'12'.repeat(31),true,{},null].map(key=>({key,loaded:true,deployed:false})),
   {key:scalar,extra:true,loaded:false,deployed:false}];
  for(const row of cases) {
   state.defaultsOverride={...(row.key===undefined?{}:{relay_key:row.key}),...(row.extra?{extra:'refused'}:{})};
   await call('Page.reload',{},sessionId);await wait("document.querySelector('#tau-store')?.dataset.state==='none'");
   const r=await report();
   assert.equal(r.provider_configuration.relay_deployed,row.deployed);
   assert.equal(await evaluate("document.querySelector('#tau-provider-origin').value"),row.loaded?'https://provider.example':'');
   assert.equal(await evaluate("document.querySelector('#tau-poc-model').value"),row.loaded?'example-model':'');
   assert.equal(await evaluate("document.querySelector('#tau-credit-amount').value"),row.loaded?'1200':'1000');
   assert.equal(await evaluate("document.querySelector('#tau-relay-deployment-status').textContent.includes('manual enrollment')"),!row.deployed);
   if (row.key !== undefined && row.loaded && !row.deployed) {
    assert.match(await evaluate("document.querySelector('#tau-defaults-status').textContent"),/poc-defaults\.json relay_key was refused/);
   }
   assert.equal(await invoke(key=>document.body.textContent.includes(key)||[...document.querySelectorAll('input,textarea')].some(n=>n.value.includes(key)),scalar),false);
   assert.equal(JSON.stringify(r).includes(scalar),false);
  }
  check(true,'optional relay scalar validation preserves valid public defaults and refuses other extra fields');return;
 }
 if(name==='credit-defaults-urls'){
  const fields=['provider-origin','provider-relay','poc-relay','poc-endpoint','poc-model','credit-amount'];
  const read=()=>evaluate(`Object.fromEntries(${JSON.stringify(fields)}.map(k=>[k,document.querySelector('#tau-'+k).value]))`);
  const base={provider_origin:'https://provider.example',relay_url:'wss://relay.example/',chat_endpoint:'https://credit.example/v1/chat/completions',model:'example-model',topup_sat:1200};
  const fallback={'provider-origin':'','provider-relay':'','poc-relay':'','poc-endpoint':'','poc-model':'','credit-amount':'1000'};
  const invalid={
   provider_origin:[undefined,'https:provider.example','https:/provider.example','https:///provider.example','https:////provider.example','https://provider.example/extra/..','https://provider.example//','https://provider.example:','https://provider.example:65536','https://-provider.example','https://provider..example','https://127.1','https://provider.example/path'],
   relay_url:['wss:relay.example/','wss:/relay.example/','wss:///relay.example/','wss://relay.example/../','wss://relay.example/a/./','wss://relay.example','wss://relay.example:0/','wss://relay.example:65536/','wss://relay.example:/','wss://relay..example/','wss://relay.example/a!b/'],
   chat_endpoint:['https:credit.example/v1/chat/completions','https:/credit.example/v1/chat/completions','https:///credit.example/v1/chat/completions','https://credit.example:0/v1','https://credit.example:/v1','https://credit.example:65536/v1','https://credit..example/v1','https://xn--name.example/v1','https://127.1/v1','https://credit.example/a[b]']
  };
  const reload=async override=>{
   state.defaultsOverride=override;await call('Page.reload',{},sessionId);
   await wait("document.querySelector('#tau-defaults-status') && !document.querySelector('#tau-defaults-status').textContent.includes('Reading')");
  };
  for(const [field,values]of Object.entries(invalid))for(const value of values){
   await reload({[field]:value});assert.deepEqual(await read(),fallback,field+': '+value);
   assert.match(await evaluate("document.querySelector('#tau-defaults-status').textContent"),new RegExp(`^poc-defaults\\.json: (?:${field}:|Add the required fields: ${field}\\.)`));
  }
  for(const override of [{},{provider_origin:'https://provider.example:8443/',relay_url:'wss://relay.example:8443/route_v1/sub-path/',chat_endpoint:"https://credit.example:8443/v1/chat_completions~!$&'()*+,;=:"},{provider_origin:'https://[::1]:8443/',relay_url:'wss://127.0.0.1/v1/',chat_endpoint:'https://127.0.0.1:8443/v1/chat/completions'}]){
   await reload(override);const expected={...base,...override};
   assert.deepEqual(await read(),{'provider-origin':expected.provider_origin,'provider-relay':expected.relay_url,'poc-relay':expected.relay_url,'poc-endpoint':expected.chat_endpoint,'poc-model':expected.model,'credit-amount':String(expected.topup_sat)});
   assert.match(await evaluate("document.querySelector('#tau-defaults-status').textContent"),/loaded/);
  }
  check(true,'the actual defaults loader refuses repaired URL spellings atomically and accepts supported paths');return;
 }
 if(name.startsWith('credit-defaults')){
  await wait("!document.querySelector('#tau-defaults-status').textContent.includes('Reading')");
  if(name==='credit-defaults-directory')assert.deepEqual(state.defaultsPaths,['/nested/poc-defaults.json']);
  const values=await evaluate("Object.fromEntries(['provider-origin','provider-relay','poc-relay','poc-endpoint','poc-model','credit-amount'].map(k=>[k,document.querySelector('#tau-'+k).value]))");
  if(name==='credit-defaults'||name==='credit-defaults-directory'){
   assert.equal(values['provider-origin'],'https://provider.example');assert.equal(values['provider-relay'],'wss://relay.example/');assert.equal(values['poc-endpoint'],'https://credit.example/v1/chat/completions');assert.equal(values['poc-model'],'example-model');assert.equal(values['credit-amount'],'1200');
  }else{assert.equal(values['provider-origin'],'');assert.equal(values['provider-relay'],'');assert.equal(values['poc-endpoint'],'');assert.equal(values['poc-model'],'');assert.equal(values['credit-amount'],'1000');}
  const expected = ['credit-defaults', 'credit-defaults-directory'].includes(name) ? /loaded/ : /^poc-defaults\.json: (File missing|topup_sat)/;
  assert.match(await evaluate("document.querySelector('#tau-defaults-status').textContent"), expected);
  return;
 }
 await invoke(()=>{document.querySelector('#tau-passphrase').value=document.querySelector('#tau-confirm').value='durable fixture passphrase';document.querySelector('#tau-create').click();});
 await wait("!document.querySelector('#tau-seed-backup-answer').disabled");await click('#tau-seed-backup-answer');await wait("!document.querySelector('#tau-seed-backup-skip').disabled");await click('#tau-seed-backup-skip');
 await wait("!document.querySelector('#tau-credit-invoice').disabled");
 check(await evaluate("document.querySelector('#tau-credit-status').textContent==='No inference credit yet.' && document.querySelector('#tau-credit').textContent.includes(\"If the store is lost, the credit is lost.\")"),'initial credit notice and range precede funding');
 if(name==='credit-account-write'){
  await workerEvaluate(`(async()=>{const m=await import(new URL('./pkg/tau_web.js',self.location.href).href);await m.test_seed_backup_fail_append();})()`);
  const r=await request({action:'invoice',amount:1000});assert.match(r.credit_error,/store write failed/);assert.equal(state.invoiceCalls,0);
  const accounts=state.accountCalls;await request({action:'invoice',amount:1000});assert.equal(state.accountCalls,accounts,'write hold prevents a second account dispatch');
  assert.equal(state.invoiceCalls,0);check(true,'failed account append withholds invoices and retains the write hold');return;
 }
 if(name==='credit-balance-loss-refresh'){
  state.mode='invoice-fail';await request({action:'invoice',amount:1000});
  assert.equal((await report()).credit.account,true);assert.equal((await report()).credit.invoices.length,0);
  for(const mode of ['balance-lost','balance-badbody']){
   state.mode='normal';state.balance=0.789;await request({action:'check'});
   assert.equal((await report()).credit.can_start,true);
   state.mode=mode;const failed=await request({action:'refresh'});
   assert.equal(failed.credit_error,"Couldn't read inference credit balance.");
   assert.equal(failed.credit.balance,null);assert.equal(failed.credit.can_start,false);
   assert.equal(failed.credit.invoices.length,0);assert.equal(state.accountCalls,1);assert.equal(state.invoiceCalls,1);
  }
  state.mode='normal';await request({action:'check'});assert.equal((await report()).credit.can_start,true);
  check(true,'lost or undecodable current balance reads clear cached credit on the same account without issuing an invoice');return;
 }
 if(name==='credit-double-press'){
  state.delay=250;
  await message({credit_request:{action:'invoice',amount:1000}});await message({credit_request:{action:'invoice',amount:1000}});
  await wait('fixtureReports.some(r=>r.credit_error?.includes("still in progress"))');
  await wait('fixtureReports.at(-1)?.credit?.invoices?.length===1');
  assert.equal(state.accountCalls,1);assert.equal(state.invoiceCalls,1);check(true,'duplicate funding presses share one serialized mutation');return;
 }
 if(name==='credit-failures'){
  for(const mode of ['account-fail','account-lost']){
   state.mode=mode;const r=await request({action:'invoice',amount:1000});assert.match(r.credit_error,/Couldn't create the credit account/);assert.equal(state.invoiceCalls,0);assert.equal((await journal(creditId)).account_records,0);
  }
  state.mode='balance-fail';await request({action:'invoice',amount:1000});assert.equal(state.invoiceCalls,0);assert.equal((await journal(creditId)).account_records,1);
  const accounts=state.accountCalls;
  for(const mode of ['invoice-fail','invoice-lost','invoice-invalid']){
   state.mode=mode;const r=await request({action:'invoice',amount:1000});assert.ok(r.credit_error);assert.equal(state.accountCalls,accounts);assert.equal(r.credit.invoices.length,0);assert.equal(await evaluate("document.querySelectorAll('#tau-credit-invoices a').length"),0);
  }
 }
 state.mode=name==='credit-expiry'?'past-signed-expiry':'normal';
 await request({action:'invoice',amount:1000});
 await wait('fixtureReports.at(-1)?.credit?.invoices?.length===1');
 const idScan=await journal(creditId),keyScan=await journal(defaultKey);
 assert.equal(idScan.account_records,1);assert.equal(idScan.account_contains,true);assert.equal(idScan.contains,false);assert.equal(keyScan.account_contains,true);assert.equal(keyScan.contains,false);
 if(name==='credit-expiry'){
  assert.ok((await report()).credit.invoices[0].expires_at < state.invoices[0].expires_at);
  check(await evaluate(`(() => {const invoices=document.querySelector('#tau-credit-invoices');return invoices.textContent.includes('Invoice expired.') && !invoices.querySelector('a,button,[data-invoice-expires]') && !document.querySelector('#tau-credit-check').disabled;})()`),
   'a signed deadline in the past hides payment controls and leaves Check now available');
 } else {
  check(await evaluate("document.querySelector('#tau-credit-invoices a').getAttribute('href').startsWith('lightning:lnbc') && document.querySelector('#tau-credit-invoices').textContent.includes('1000 sat') && document.querySelector('#tau-credit-invoices [data-invoice-expires]').textContent.includes('minutes left')"),'saved invoice has amount, wallet link, Copy and countdown');
 }
 if(name==='edge-paid-invoices'){await edgePaidInvoices(c,{request,report});return;}
 if(name==='edge-focus-provider'){await edgeFocusPending(c,{request,report});return;}
 if(name==='credit-new-balance-failure'){
  state.mode='balance-fail';await checked();
  assert.equal((await report()).credit.invoices[0].outcome,'unknown');
  assert.match(await evaluate("document.querySelector('#tau-credit-invoices').textContent"),/Payment status unknown\./);
  assert.equal(await evaluate("document.querySelector('#tau-credit-invoice').disabled"),true);
  assert.equal(await evaluate("document.querySelector('#tau-credit-check').disabled"),false);
  await request({action:'invoice',amount:1000});assert.equal(state.invoiceCalls,1);
  state.mode='normal';await checked();assert.equal((await report()).credit.invoices[0].outcome,'pending');
  assert.equal(state.invoiceCalls,1);check(true,'New requires a fresh balance read, retains manual checking and recovers without another invoice');return;
 }
 if(name==='credit-resolved-history'){
  for(const [status,amountPaid,balance,outcome] of [['Settled',0.00001,0.78,'paid'],['Expired',0.00001,0.9,'paid'],['Expired',0,0,'expired_unpaid']]){
   Object.assign(state,{status,amountPaid,balance,mode:'normal'});await checked();
   const index=(await report()).credit.invoices.length-1;
   assert.equal((await report()).credit.invoices[index].outcome,outcome);
   const historical=(await report()).credit.invoices[index];
   for(const [mode,balance]of [['status-fail',0.5],['balance-fail',0.5],['normal',0]]){
    Object.assign(state,{mode,balance,status:'Expired',amountPaid:0.00001});await checked();
    assert.deepEqual((await report()).credit.invoices[index],historical);
    assert.equal((await report()).credit.balance,mode==='balance-fail'?null:balance);
    assert.equal(await evaluate("document.querySelector('#tau-credit-invoice').disabled"),false);
    await message({lifecycle:'hidden'});const before=state.statusCalls;const completed=await evaluate('fixtureEvents.filter(e=>e.fixture_lifecycle_complete==="visible").length');await message({lifecycle:'visible'});
    await wait(`fixtureEvents.filter(e=>e.fixture_lifecycle_complete==='visible').length>${completed}`);
    for(let n=0;n<100&&state.statusCalls===before;n++)await new Promise(r=>setTimeout(r,10));assert.ok(state.statusCalls>before);
    assert.deepEqual((await workerCall('open','')).credit.invoices[index],historical);
    await call('Page.reload',{},sessionId);await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
    await invoke(()=>{document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
    await wait('fixtureEvents.some(e=>e.fixture_unlock_complete)');
    assert.deepEqual((await report()).credit.invoices[index],historical);
    assert.equal((await report()).credit.balance,mode==='balance-fail'?null:balance);
   }
   state.mode='normal';state.balance=0;state.status='New';await request({action:'invoice',amount:1000});
   assert.equal((await report()).credit.invoices.length,index+2);
  }
  state.mode='status-fail';await checked();assert.equal((await report()).credit.invoices.at(-1).outcome,'unknown');
  const count=state.invoiceCalls;await request({action:'invoice',amount:1000});assert.equal(state.invoiceCalls,count);
  check(true,'established paid and expired-unpaid histories survive manual, return and unlock refresh while unresolved invoices still block');return;
 }
 if(name==='credit-control-account'){
  const r=await request({action:'configure',endpoint:inferenceEndpoint,model:'example-model'});assert.ok(r.credit_error);
  const protectedValue=await workerCall('test_poc_protect_output',JSON.stringify({account:creditId,key:defaultKey}));
  assert.ok(!JSON.stringify(protectedValue).includes(creditId)&&!JSON.stringify(protectedValue).includes(defaultKey),'account credential refused by filter');
  const before=(await journal(creditId)).records;
  const probe=await workerCall('test_credit_append_probe',creditId);assert.equal(probe.refused,true,'account credential refused at commit');assert.equal((await journal(creditId)).records,before);
  check(true,'account credential filter refuses ordinary records');return;
 }
 if(name==='credit-expiry'){
  const count=state.invoiceCalls;
  for(const [status,paid,mode,balance] of [['New',0,'normal',0],['Invalid',0,'normal',0],['Unknown',0,'normal',0],['Expired',1,'normal',0],['Expired',0,'missing-paid',0],['Expired',0,'malformed-paid',0],['Expired',0,'balance-fail',0],['Expired',0,'mismatch',0],['Expired',0,'status-fail',0]]){
   Object.assign(state,{status,amountPaid:paid,mode,balance});await checked();
   assert.equal(await evaluate("document.querySelector('#tau-credit-invoice').disabled"),true,'unknown outcome never enables another invoice');await request({action:'invoice',amount:1000});assert.equal(state.invoiceCalls,count);
  }
  Object.assign(state,{status:'Expired',amountPaid:0,mode:'normal',balance:0});await checked();
  assert.equal(await evaluate("document.querySelector('#tau-credit-invoice').disabled"),false);assert.equal(await evaluate("document.querySelector('#tau-credit-invoice').textContent"),'Get a new invoice');
  await request({action:'invoice',amount:1200});assert.equal((await report()).credit.invoices.length,2);
  Object.assign(state,{status:'Expired',amountPaid:0,balance:0.78});await checked();assert.equal((await report()).credit.invoices.at(-1).outcome,'paid');
  check(true,'all three unpaid conditions and identity are necessary; positive continuations retain history');return;
 }
 if(name==='credit-funding'){
  await invoke(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{globalThis.fixtureCopied=value;}}}));
  await invoke(()=>[...document.querySelectorAll('#tau-credit-invoices button')].find(b=>b.textContent==='Copy').click());
  await wait('globalThis.fixtureCopied');assert.equal(await evaluate('fixtureCopied'),state.invoices[0].lightning_invoice);
  await invoke(()=>{globalThis.fixtureDateNow=Date.now;Date.now=()=>fixtureDateNow()+61000;});
  await wait(`document.querySelector('#tau-credit-invoices [data-invoice-expires]').textContent==='1 minutes left'`);
  await invoke(()=>{Date.now=fixtureDateNow;});
  const before=state.statusCalls;await new Promise(resolve=>setTimeout(resolve,5200));assert.ok(state.statusCalls>before,'visible automatic status poll');
  const times=state.requests.filter(r=>r.route.startsWith('/topup/status')).map(r=>r.at);assert.ok(times.every((t,i)=>i===0||t-times[i-1]>=4900));
 }
 if(name==='credit-poll-bounds'){
  await message({lifecycle:'hidden'});const before=state.statusCalls;
  await new Promise(r=>setTimeout(r,5200));assert.equal(state.statusCalls,before,'hidden page does not poll');
  await message({lifecycle:'visible'});await wait(`fixtureReports.at(-1)?.store_state==='unlocked'`);
  for(let n=0;n<100&&state.statusCalls===before;n++)await new Promise(r=>setTimeout(r,25));assert.ok(state.statusCalls>before,'visibility return reads saved invoice');
  const expiry=state.invoices[0].expires_at;
  await workerEvaluate(`globalThis.fixtureCreditDateNow=Date.now;Date.now=()=>${(expiry+61)*1000}`);
  const stopped=state.statusCalls;await new Promise(r=>setTimeout(r,5200));assert.equal(state.statusCalls,stopped,'automatic reads stop at expiry plus sixty');
  await checked();assert.ok(state.statusCalls>stopped,'manual Check now remains available');assert.equal(state.invoiceCalls,1);
  await workerEvaluate('Date.now=fixtureCreditDateNow');check(true,'credit polling obeys visibility and expiry bounds without minting');return;
 }
 Object.assign(state,{status:'Settled',mode:'balance-fail',balance:0.789});await checked();
 assert.equal((await report()).credit.invoices.at(-1).outcome,'seen');assert.equal((await report()).credit.can_start,false);
 Object.assign(state,{status:'Settled',mode:'normal',balance:0.789});await checked();
 assert.equal((await report()).credit.balance_text,'Inference credit: 0.78 USD, as reported by the credit service');
 if(name==='credit-existing-balance'){
  Object.assign(state,{status:'Settled',mode:'normal',balance:0.789});await checked();
  assert.equal((await report()).credit.invoices.at(-1).outcome,'paid');
  state.status='New';await request({action:'invoice',amount:1000});await checked();
  assert.equal((await report()).credit.invoices.at(-1).outcome,'pending');
  assert.equal((await report()).credit.can_start,true,'pending invoice retains freshly reported existing credit');
  assert.equal(await evaluate("document.querySelector('#tau-credit-invoice').disabled"),true,'existing balance does not permit replacement');
  await call('Page.reload',{},sessionId);await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await invoke(()=>{document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
  await wait('fixtureReports.at(-1)?.credit?.can_start===true && fixtureReports.at(-1)?.credit?.invoices?.length===2');
  assert.equal((await report()).credit.invoices.at(-1).outcome,'pending');
  const blocked=await request({action:'invoice',amount:1000});assert.match(blocked.credit_error,/unresolved/);
  assert.equal(state.accountCalls,1);assert.equal(state.invoiceCalls,2);assert.equal(state.mintCalls,0);
  check(true,'pending top-up preserves existing credit across unlock while withholding another invoice');return;
 }
 if(name==='credit-funding'||name==='credit-failures'){check(true,'settlement reads balance and keeps account values out of page messages');return;}
 await enrollFixture(invoke,info);
 await wait('fixtureReports.at(-1)?.poc_targets?.length===1');
 await invoke(endpoint=>{document.querySelector('#tau-poc-endpoint').value=endpoint;document.querySelector('#tau-poc-model').value='example-model';const goal=document.querySelector('[data-credit-goal]');goal.value='Install and check a small service';goal.dispatchEvent(new Event('input',{bubbles:true}));},inferenceEndpoint);
 if(name==='credit-goal-drafts'){
  await request({action:'check'});
  assert.equal(await evaluate("document.querySelector('[data-credit-goal]').value"),'Install and check a small service');
 }
 if(process.env.TAU_LAYOUT_CREDIT==='1') {
  await invoke(()=>{for(const id of ['tau-poc-endpoint','tau-poc-model'])document.getElementById(id).dispatchEvent(new Event('input',{bubbles:true}));});
  const disclosure="Inference uses a key capped at 0.25 USD of your credit and valid 24 hours (requested limits, per key). A new key with the same limits is made after each Unlock or New key press, so a session can use more than 0.25 USD in total; your credit balance is the overall limit.";
  assert.ok(await evaluate(`document.querySelector('#tau-poc-targets').innerText.includes(${JSON.stringify(disclosure)})`),'exact credit Start disclosure stays visible');
  assert.ok(await evaluate("document.querySelector('[data-inference-approval]').innerText.includes(document.querySelector('#tau-poc-endpoint').value) && document.querySelector('[data-inference-approval]').innerText.includes(document.querySelector('#tau-poc-model').value)"),'Start shows its exact endpoint and model');
  await phoneSnapshot(c,'credit-before-start');
  await call('Emulation.setDeviceMetricsOverride',{width:360,height:844,deviceScaleFactor:1,mobile:true},sessionId);
  await phoneSnapshot(c,'credit-before-start-360');
 }
 state.onMint=async key=>{await control({inference:{key:key.api_key,commands:[]}});};
 if(name.startsWith('credit-mint-verification-'))await control({reads:{hold:true}});
 if(name==='credit-lifecycle')state.delay=1200;
 if(name==='credit-late-lock'||name==='credit-late-end')await hold('credit_mint_return');
 if(stopDuringMint)await hold('credit_mint_writer');
 if(name==='credit-late-lock')await workerEvaluate(`globalThis.fixtureOriginalSend=self.postMessage.bind(self);self.postMessage=(value,...transfer)=>{if(value?.runtime_retired===true)globalThis.fixtureRetirementAck=value;else fixtureOriginalSend(value,...transfer);};`);
 await invoke(()=>[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Start session machine-a').click());
 if(stopDuringMint){
  await point('credit_mint_writer');
  await workerEvaluate(`(async()=>{const m=await import(new URL('./pkg/tau_web.js',self.location.href).href);m.wake_tasks();})()`);
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.revision>0');
  const reports=await evaluate('fixtureReports.length');
  await release('credit_mint_writer');
  await wait("fixtureEvents.some(e=>e.fixture_credit_complete==='start')");
  assert.ok(!await evaluate(`fixtureReports.slice(${reports}).some(r=>r.credit_error)`),'Start can mint after the wake advances its live task');
 }
 if(name==='credit-late-lock'||name==='credit-late-end'){
  await point('credit_mint_return');
  const session=(await workerCall('open','')).sessions[0].identity;
  if(name==='credit-late-lock'){
   await click('#tau-lock');await wait("document.querySelector('#tau-store')?.dataset.state==='locking'");
   await workerEvaluate('fixtureCreditRelease("credit_mint_return")');
  }else{
   await message({task:{action:'end-session',session}});await wait(selectedEnd(session));
  }
  if(name!=='credit-late-lock')await release('credit_mint_return');
  for(let n=0;n<200&&!state.deletes.includes('key-1');n++)await new Promise(r=>setTimeout(r,25));
  assert.ok(state.deletes.includes('key-1'),'late returned key revoked best effort');
  assert.equal(await workerEvaluate(`(async()=>{const m=await import(new URL('./pkg/tau_web.js',self.location.href).href);return m.poc_key_is_set();})()`),false);
  if(name==='credit-late-end')assert.equal((await journal('')).mint_names.length,1);
  else {await workerEvaluate('fixtureOriginalSend(fixtureRetirementAck)');await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");}
  check(true,'retirement rejects the late key and still attempts narrow cleanup');return;
 }
 if(name==='credit-lifecycle'){
  for(let n=0;n<100&&!state.mintCalls;n++)await new Promise(r=>setTimeout(r,25));
  await click('#tau-lock');await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await new Promise(r=>setTimeout(r,1500));
  assert.equal(await evaluate("document.querySelector('#tau-poc-key').value"),'');check(true,'Lock retires a pending mint without actionable handback');return;
 }
 await wait('fixtureReports.at(-1)?.sessions?.[0]?.credit_backed && fixtureReports.at(-1)?.poc_configuration?.key_set');
 await wait("fixtureEvents.some(e=>e.fixture_credit_complete==='start')");
 const session=(await report()).sessions[0].identity;
 if(name.startsWith('edge-')){await wait("fixtureEvents.some(e=>e.fixture_credit_complete==='start')");await edgeSession(c,{request,report,workerCall,journal,session,selectedEnd:selectedEnd(session)});return;}
 if(process.env.TAU_LAYOUT_CREDIT==='1'){assert.equal(await evaluate("document.querySelector('[data-credit-new-key]')?.tagName"),'BUTTON');await phoneSnapshot(c,'credit-session');}
 assert.equal(state.mintCalls,1);assert.equal((await journal(state.keys[0].api_key)).contains,false);
 assert.ok((await journal('')).mint_names.includes(state.keys[0].name));
 if(name==='credit-configure-admitted'){
  // Pause the task after approval while the session's credit key stays held.
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  await invoke(()=>[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Show public keys machine-a').click());
  const keys=await wait('fixtureReports.at(-1)?.poc_keys');assert.equal((await control({keys})).installed,true);
  await wait("document.querySelector('[data-requirements-decision=approve]')");
  await workerEvaluate(`globalThis.fixtureCreditRefusal={status:503,error:'private-prefix'}`);
  await click('[data-requirements-decision=approve]');
  await wait(`fixtureReports.at(-1)?.tasks?.[0]?.pause_reason==='inference provider request refused (HTTP 503)'`);
  await workerEvaluate('globalThis.fixtureCreditRefusal=null');
  const paused=await report();
  assert.equal(paused.poc_configuration.key_set,true);assert.equal(paused.credit.selected,true);
  const minted=state.mintCalls,creditKey=state.keys.at(-1).api_key;
  // A second loopback endpoint on the fixture's origin; the model stays the admitted one.
  const admitted=new URL(inferenceEndpoint),other=admitted.origin+'/other'+admitted.pathname;
  assert.notEqual(other,inferenceEndpoint);
  await workerEvaluate(`{
   const fetchFromFixture=globalThis.fetch;
   globalThis.fetch=(input,options)=>{
    const request=input instanceof Request?input:new Request(input,options);
    if(request.url===${JSON.stringify(other)}){
     postMessage({fixture_other_endpoint:{credit_key:request.headers.get('Authorization')===${JSON.stringify('Bearer '+creditKey)}}});
     return Promise.resolve(new Response(JSON.stringify({error:'private-prefix'}),{status:503}));
    }
    return fetchFromFixture(input,options);
   };
  }`);
  await invoke(value=>{document.querySelector('#tau-poc-endpoint').value=value;},other);
  assert.equal(await evaluate("document.querySelector('#tau-poc-model').value"),'example-model');
  const configures="fixtureEvents.filter(e=>e.fixture_credit_complete==='configure').length";
  const pressed=await evaluate(configures),reports=await evaluate('fixtureReports.length');
  await click('#tau-credit-configure');
  await wait(`${configures}>${pressed}`);
  const refused=await evaluate(`fixtureReports.slice(${reports}).find(r=>r.credit_error)`);
  await control({inference:{key:creditKey,commands:[null]}});
  const requests=(await report()).tasks[0].requests;
  await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
  await wait(`fixtureReports.at(-1)?.tasks?.[0]?.requests>${requests} && (fixtureReports.at(-1)?.tasks?.[0]?.status==='complete' || fixtureReports.at(-1)?.tasks?.[0]?.pause_reason)`);
  const sent=await evaluate("fixtureEvents.filter(e=>Object.hasOwn(e,'fixture_other_endpoint')).map(e=>e.fixture_other_endpoint)");
  assert.deepEqual(sent.filter(e=>e.credit_key),[],'the credit session key never reaches an endpoint the session did not admit');
  assert.deepEqual(sent,[],'Resume sends nothing to the endpoint the credit press tried to install');
  assert.equal(refused?.credit_error,'Use the admitted inference configuration for the existing session.');
  assert.equal(refused.poc_configuration.configuration.endpoint,inferenceEndpoint);
  assert.equal(refused.credit.selected,true);
  await wait("fixtureReports.at(-1)?.tasks?.[0]?.status==='complete'");
  assert.equal(state.mintCalls,minted,'Resume uses the held credit key at the admitted endpoint');
  check(true,'the credit button cannot move a live credit session key to an endpoint the session never admitted');return;
 }
 if(name==='credit-byo-wake'){
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  await invoke(()=>[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Show public keys machine-a').click());
  const keys=await wait('fixtureReports.at(-1)?.poc_keys');
  assert.equal((await control({keys})).installed,true);
  await wait("document.querySelector('[data-requirements-decision=approve]')");
  // Park approval's continuation so applying the key is what starts the wake.
  const wake=`poc_automatic_resume_${(await report()).tasks[0].id}`;
  await hold(wake);
  await click('[data-requirements-decision=approve]');
  await point(wake);
  const running=(await workerCall('open','')).tasks[0];
  assert.equal(running.status,'running');
  // Change the admitted endpoint spelling while keeping the request on the same fixture.
  const endpoint=inferenceEndpoint.replace(/:(\d+)\//, ':0$1/');
  const key='synthetic-typed-credential-482700';
  assert.notEqual(endpoint,inferenceEndpoint);
  const minted=state.mintCalls;
  await hold('poc_inference_writer');
  await invoke(({endpoint,key})=>{
   document.querySelector('#tau-poc-endpoint').value=endpoint;
   document.querySelector('#tau-poc-key').value=key;
   document.querySelector('#tau-poc-inference-form').requestSubmit();
  },{endpoint,key});
  await wait("fixtureEvents.some(e=>e.poc_configure_status==='applied')");
  await wait("fixtureEvents.some(e=>e.fixture_point==='poc_inference_writer') || fixtureReports.at(-1)?.store_error?.includes('automatic continuation waits for the admitted endpoint')");
  assert.equal(state.mintCalls-minted,0,'the wake must not create a credit key after applying an operator key');
  const after=await report();
  assert.equal(after.credit.selected,false);
  assert.equal(after.poc_configuration.configuration.endpoint,endpoint);
  assert.equal(after.poc_configuration.key_set,true);
  assert.equal(after.tasks[0].requests,running.requests);
  await release(wake);
  await wait("fixtureEvents.some(e=>e.fixture_action==='requirements')");
  await release('poc_inference_writer');
  const assertCreditRefusal=async draft=>{
   await invoke(value=>{document.querySelector('#tau-poc-endpoint').value=value;},draft);
   const reports=await evaluate('fixtureReports.length');
   const attempts=await evaluate("fixtureEvents.filter(e=>e.fixture_credit_complete==='configure').length");
   await click('#tau-credit-configure');
   await wait(`fixtureEvents.filter(e=>e.fixture_credit_complete==='configure').length>${attempts}`);
   const refused=await evaluate(`fixtureReports.slice(${reports}).find(r=>r.credit_error)`);
   assert.equal(refused?.credit_error,'This session is using your own AI key. Press New key to switch back to its credit configuration.');
   assert.equal(refused.poc_configuration.key_set,true);
   assert.equal(refused.poc_configuration.configuration.endpoint,endpoint);
   assert.equal(refused.credit.selected,false);
   assert.equal(state.mintCalls,minted,'the configuration refusal does not mint a credit key');
  };
  await assertCreditRefusal(endpoint);
  await assertCreditRefusal('');
  const checks="fixtureEvents.filter(e=>e.fixture_credit_complete==='check').length";
  const completedChecks=await evaluate(checks);
  let releaseBalance,balanceTimer;
  const balanceHeld=new Promise((entered,reject)=>{
   balanceTimer=setTimeout(()=>reject(Error('Check now did not read the balance')),15000);
   state.onBalance=()=>new Promise(unblock=>{
    state.onBalance=null;
    releaseBalance=unblock;
    clearTimeout(balanceTimer);
    entered();
   });
  });
  try {
   await Promise.all([click('#tau-credit-check'),balanceHeld]);
   await assertCreditRefusal(endpoint);
   assert.equal(await evaluate(checks),completedChecks,'Configure refuses while Check now still awaits the balance');
  } finally {
   clearTimeout(balanceTimer);
   state.onBalance=null;
   releaseBalance?.();
  }
  await wait(`${checks}>${completedChecks}`);
  await invoke(value=>{document.querySelector('#tau-poc-endpoint').value=value;},endpoint);
  const creditDisclosure="document.querySelector('#tau-poc-targets').textContent.includes('Inference uses a key capped at 1 USD')";
  assert.equal(await evaluate(creditDisclosure),false);
  assert.ok(await evaluate("document.querySelector('#tau-poc-targets').textContent.includes('Inference uses your own AI key.')"));
  await control({inference:{key,commands:[null]}});
  await workerEvaluate(`{
   const fetchFromFixture=globalThis.fetch;
   globalThis.fetch=(request,...options)=>{
    if(request instanceof Request && request.url===${JSON.stringify(inferenceEndpoint)}){
     postMessage({fixture_byo_authorized:request.headers.get('Authorization')===${JSON.stringify('Bearer '+key)}});
    }
    return fetchFromFixture(request,...options);
   };
  }`);
  await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
  await wait("fixtureReports.at(-1)?.tasks?.[0]?.status==='complete'");
  assert.deepEqual(await evaluate("fixtureEvents.filter(e=>Object.hasOwn(e,'fixture_byo_authorized')).map(e=>e.fixture_byo_authorized)"),[true]);
  assert.equal(state.mintCalls,minted,'Resume uses the operator key at the edited endpoint');
  await click('[data-credit-new-key]');
  await wait("fixtureEvents.some(e=>e.fixture_credit_complete==='new_key')");
  assert.equal(state.mintCalls,minted+1,'an explicit New key press can select credit again');
  assert.ok(!(await report()).credit_error);
  assert.equal((await report()).credit.selected,true);
  assert.equal(await evaluate(creditDisclosure),true);
  check(true,'the wake and the refused credit switch preserve the operator key for Resume');return;
 }
 if(name==='credit-control-name'||name==='credit-control-key'){assert.deepEqual(state.orderingFailures,[],'mint name committed before actual request');check(true,name==='credit-control-name'?'mint name committed before actual request':'session key absent from every decrypted record');return;}
 if(name==='credit-goal-drafts'){
  await wait("fixtureEvents.some(e=>e.fixture_credit_complete==='start')");
  assert.equal(await evaluate("document.querySelector('[data-credit-goal]').value"),'','successful Start consumes its draft');
  assert.equal((await report()).sessions[0].goal.text,'Install and check a small service');
  await invoke(()=>{const goal=document.querySelector('[data-credit-goal]');goal.value='Unsubmitted next goal';goal.dispatchEvent(new Event('input',{bubbles:true}));});
  await request({action:'check'});assert.equal(await evaluate("document.querySelector('[data-credit-goal]').value"),'Unsubmitted next goal');
  await click('#tau-lock');await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await invoke(()=>{document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
  await wait('fixtureReports.at(-1)?.credit?.can_start');
  assert.equal(await evaluate("document.querySelector('[data-credit-goal]').value"),'','Lock clears an unsubmitted draft');
  await click('[data-end-session]');await wait(selectedEnd(session));
  assert.equal(await evaluate("document.querySelector('[data-credit-goal]').value"),'','fresh session entry stays empty');
  const history=await workerCall('store_state','');
  assert.equal(history.sessions.find(row=>row.identity===session && row.session_state==='ended').goal.text,'Install and check a small service');
  check(true,'goal drafts survive ordinary renders, are consumed on Start and cleared by Lock while original history remains');return;
 }
 if(name==='credit-refresh-contention'){
  state.status='New';await request({action:'invoice',amount:1000});
  const expiry=state.invoices.at(-1).expires_at;
  let entered;const held=new Promise(resolve=>entered=resolve);
  state.onMint=()=>new Promise(resolve=>{state.releaseMint=resolve;entered();});
  await message({credit_request:{action:'new_key',session}});await held;
  await workerEvaluate(`Date.now=()=>${(expiry+61)*1000}`);
  const statusBefore=state.statusCalls,mints=state.mintCalls,invoices=state.invoiceCalls;
  await message({credit_request:{action:'new_key',session}});
  await wait('fixtureReports.at(-1)?.credit_error?.includes("still in progress")');
  await message({lifecycle:'hidden'});await message({lifecycle:'visible'});
  assert.equal(state.statusCalls,statusBefore,'return refresh waits behind held mint');
  state.onMint=null;state.releaseMint();
  await wait('fixtureReports.at(-1)?.credit?.invoices?.at(-1)?.outcome==="unknown"');
  assert.equal(state.statusCalls,statusBefore+1,'required refresh happens once outside automatic window');
  assert.equal(state.mintCalls,mints);assert.equal(state.invoiceCalls,invoices);
  assert.equal((await report()).sessions[0].identity,session);
  check(true,'a return refresh waits behind mint outside the polling window and duplicate New key never mints twice');return;
 }
 if(name.startsWith('credit-restart-')||name==='credit-approval-mint'){
  await wait("fixtureEvents.some(e=>e.fixture_credit_complete==='start')");
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  await invoke(()=>[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Show public keys machine-a').click());
  const keys=await wait('fixtureReports.at(-1)?.poc_keys');assert.equal((await control({keys})).installed,true);
  await wait("document.querySelector('[data-requirements-decision=approve]')");
  if(name==='credit-approval-mint'){
   state.mintMode='refused';const failed=await request({action:'new_key',session});
   assert.equal(failed.credit_error,"Couldn't create this session's inference key.");
   const before=(await report()).tasks[0],attempts=state.mintCalls;
   state.mintMode='normal';
   const actions=await evaluate("fixtureEvents.filter(e=>e.fixture_action==='requirements').length");
   await click('[data-requirements-decision=approve]');
   await wait(`fixtureEvents.filter(e=>e.fixture_action==='requirements').length>${actions}`);
   assert.equal(state.mintCalls,attempts,'approval does not clear the failed-mint latch');
   assert.equal((await report()).tasks[0].requests,before.requests,'failed-mint approval consumes no inference request');
   assert.equal((await report()).tasks[0].pause_reason,"Couldn't create this session's inference key.");
   state.onMint=async key=>{await control({inference:{key:key.api_key,commands:[null]}});};
   await control({inference:{key:'synthetic-session-credential-'+(attempts+1)+'-482700',commands:[null]}});
   await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
   await wait("fixtureReports.at(-1)?.tasks?.[0]?.status==='complete'");
   assert.equal(state.mintCalls,attempts+1,'explicit Resume retains its mint-retry authority');
   assert.equal((await report()).tasks[0].requests,before.requests+1);
   check(true,'approval preserves the credit mint-failure latch and explicit Resume alone retries');return;
  }
  await control({inference:{key:state.keys[0].api_key,commands:[null]}});
  await click('[data-requirements-decision=approve]');await wait("fixtureReports.at(-1)?.tasks?.[0]?.status==='complete'");
  const old=(await report()).tasks[0];
  await click('[data-end-session]');await wait(selectedEnd(session));
  await wait('fixtureReports.at(-1)?.credit?.can_start');
  const starts=await evaluate("fixtureEvents.filter(e=>e.fixture_credit_complete==='start').length");
  const sends=(await control({inspect:true})).inference_requests;
  state.onMint=async key=>{await control({inference:{key:key.api_key,commands:[null]}});};
  await invoke(()=>{document.querySelector('[data-credit-goal]').value='Check this machine again';[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Start session machine-a').click();});
  await wait(`fixtureEvents.filter(e=>e.fixture_credit_complete==='start').length>${starts}`);
  await verifyCreditRestartHistory({evaluate,message,wait,control},old,session,sends);
  check(true,'one credit Start after End reuses the approved machine declaration and continues only its new task and checks');return;
 }
 const minted=state.mintCalls;
 await message({lifecycle:'hidden'});await message({lifecycle:'visible'});await new Promise(r=>setTimeout(r,250));assert.equal(state.mintCalls,minted);
 if(stopDuringMint){
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  await wait("document.querySelector('[data-requirements-decision=approve]')");
  const wake=`poc_automatic_resume_${(await report()).tasks[0].id}`;
  await hold(wake);
  await click('[data-requirements-decision=approve]');
  await point(wake);
  const original=(await workerCall('open','')).tasks[0];
  const before=(await journal('')).mint_names;
  await call('Page.reload',{},sessionId);
  await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await hold('credit_mint_writer');
  await invoke(()=>{document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
  await point('credit_mint_writer');
  // The automatic mint already holds the credit operation lock, so refresh cannot take this balance hold.
  const creditTimeout = 15000;
  const balanceDeadline = performance.now() + creditTimeout;
  let releaseBalance;
  const balanceHeld=new Promise((entered,reject)=>{
   const timeout=setTimeout(()=>reject(Error('automatic mint did not read the balance')),creditTimeout);
   state.onBalance=()=>new Promise(unblock=>{
    state.onBalance=null;
    releaseBalance=unblock;
    clearTimeout(timeout);
    entered();
   });
  });
  try {
   await Promise.all([release('credit_mint_writer'),balanceHeld]);
   await message({task:{action:'abandon',id:original.id}});
   await wait(`fixtureReports.at(-1)?.tasks?.find(t=>t.id===${JSON.stringify(original.id)})?.status==='abandoned'`);
  } finally {
   state.onBalance=null;
   releaseBalance?.();
  }
  // Refresh takes the same lock, so its completion orders the assertions after the mint attempt.
  await request({action:'refresh'});
  assert.ok(performance.now()<balanceDeadline,'mint and refresh finish before the held balance can time out');
  assert.equal(state.mintCalls-minted,0,'Stop task prevents the held wake from posting /keys');
  assert.deepEqual((await journal('')).mint_names,before,'the stopped wake records no mint name');
  const stopped=(await report()).tasks.find(t=>t.id===original.id);
  assert.equal(stopped.requests,original.requests,'the stopped wake consumes no inference request');
  const newKey=await request({action:'new_key',session:original.start_session});
  assert.equal(state.mintCalls-minted,1,'New key can still mint in the open session');
  assert.ok(!newKey.credit_error && newKey.poc_configuration?.key_set,'New key installs usable session custody');
  check(true,'Stop task prevents a waiting automatic mint without ending the credit session');return;
 }
 if(name==='credit-mint-pause'||name==='credit-ensure-contention'||name==='credit-balance-loss-mint'){
  await hold('poc_inference_writer');
   await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  await wait("document.querySelector('[data-requirements-decision=approve]')");await click('[data-requirements-decision=approve]');await wait("!document.querySelector('[data-requirements-decision=approve]')");await point('poc_inference_writer');
  const original=(await workerCall('open','')).tasks[0];assert.equal(original.requests,2);
  state.mintMode=name==='credit-mint-pause'?'refused':'normal';await call('Page.reload',{},sessionId);await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  await workerEvaluate(`globalThis.fixtureCreditRefusal={status:503,error:'private-prefix'}`);
  if(name==='credit-balance-loss-mint')state.mode='balance-lost';
  let balanceEntered, balanceHeld;
  if(name==='credit-ensure-contention'){
   await hold('poc_progress_publication');
   balanceHeld=new Promise(resolve=>balanceEntered=resolve);
   state.onBalance=()=>new Promise(resolve=>{state.releaseBalance=resolve;balanceEntered();});
  }
  await invoke(()=>{document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
  if(name==='credit-ensure-contention'){
   await point('poc_progress_publication');await balanceHeld;
   await release('poc_progress_publication');
   assert.equal(state.mintCalls,1,'automatic key work waits behind refresh');
   state.onBalance=null;state.releaseBalance();
   await wait(`fixtureReports.at(-1)?.tasks?.[0]?.requests===3 && fixtureReports.at(-1)?.tasks?.[0]?.pause_reason==='inference provider request refused (HTTP 503)'`);
   assert.equal(state.mintCalls,2);assert.equal((await report()).tasks[0].id,original.id);
   assert.equal((await report()).tasks[0].start_session,original.start_session);assert.equal((await report()).tasks[0].pending,null);
   check(true,'eligible keyless work waits behind a held refresh and continues once without a phantom Request');return;
  }
  const failedMessage=name==='credit-balance-loss-mint'?"Couldn't read inference credit balance.":"Couldn't create this session's inference key.";
  const attempts=name==='credit-balance-loss-mint'?1:2;
  await wait(`fixtureReports.at(-1)?.tasks?.[0]?.pause_reason===${JSON.stringify(failedMessage)}`);
  assert.equal(state.mintCalls,attempts);assert.equal((await report()).tasks[0].requests,original.requests);
  if(name==='credit-balance-loss-mint'){assert.equal((await report()).credit.balance,null);assert.equal((await report()).credit.can_start,false);}
  await request({action:'check'});await message({lifecycle:'resume'});await new Promise(r=>setTimeout(r,250));assert.equal(state.mintCalls,attempts,'prerequisite wakeups do not retry a failed mint');
  state.mode='normal';state.mintMode='normal';await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
  await wait(`fixtureReports.at(-1)?.tasks?.[0]?.requests===3 && fixtureReports.at(-1)?.tasks?.[0]?.pause_reason==='inference provider request refused (HTTP 503)'`);
  assert.equal(state.mintCalls,attempts+1);assert.equal((await report()).tasks[0].id,original.id);
  check(true,'one failed automatic mint pauses without consuming inference; explicit Resume retries under a new name');return;
 }
 if(name==='credit-refusals'){
  await workerEvaluate(`globalThis.fixtureCreditRefusal={status:401,error:'API key expired'}`);
   await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  await wait("document.querySelector('[data-requirements-decision=approve]')");await click('[data-requirements-decision=approve]');await wait("!document.querySelector('[data-requirements-decision=approve]')");
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.requests>0 && fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');
  assert.equal((await report()).tasks[0].pause_reason,"This session's inference key expired.");
  for(const [status,error,balance,expected] of [
   [402,`Insufficient credit on credit id ${creditId.slice(0,14)}: this request requires a minimum balance of $0.0002 and your current balance is $0.0000. Please top up.`,0.0001,'Inference credit used up.'],
   [402,'Insufficient credit: minimum $0.0002',0.78,'The credit service refused this request.'],
   [401,'private-prefix',0.78,'The credit service refused this request.'],
   [403,'private-prefix',0.78,'The credit service refused this request.'],
   [429,'private-prefix',0.78,'The credit service refused this request.'],
   [503,'private-prefix',0.78,'inference provider request refused (HTTP 503)']]){
   state.balance=0.78;const minted=await request({action:'new_key',session});assert.ok(!minted.credit_error,minted.credit_error);state.balance=balance;
   await workerEvaluate(`globalThis.fixtureCreditRefusal=${JSON.stringify({status,error})}`);
   const requests=(await report()).tasks[0].requests;
   await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
   await wait(`fixtureReports.at(-1)?.tasks?.[0]?.requests>${requests} && fixtureReports.at(-1)?.tasks?.[0]?.pause_reason`);
   assert.equal((await report()).tasks[0].pause_reason,expected);
  }
  const page=await evaluate('document.body.textContent');assert.ok(!page.includes('private-prefix')&&!page.includes(creditId.slice(0,14)));
  check(true,'recorded refusal shapes pause with fixed protected sentences after a fresh balance read');return;
 }
 if(name==='credit-key'){
  for(const mode of ['wrong-cap','wrong-expiry','reset','missing-cap','refused','lost','normal']){
   state.mintMode=mode;const r=await request({action:'new_key',session});
   if(mode!=='normal')assert.equal(r.credit_error,"Couldn't create this session's inference key.");else assert.ok(!r.credit_error);
  }
  assert.ok(state.listCalls>=6);assert.ok(state.deletes.includes('key-1'));assert.ok(state.deletes.includes('key-'+(state.mintCalls-1)),'lost answer located by committed name');
  assert.equal(new Set(state.keys.map(k=>k.name)).size,state.keys.length);
  for(const key of state.keys)assert.equal((await journal(key.api_key)).contains,false);
  await click('[data-end-session]');await wait(selectedEnd(session));
  check(true,'Start, hide, New key limits and prior-name cleanup preserve one session');return;
 }
 // Reuse the real relay and command runner: collection must precede a new mint.
 await invoke(()=>[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Show public keys machine-a').click());
 const keys=await wait('fixtureReports.at(-1)?.poc_keys');assert.equal((await control({keys})).installed,true);
 const command=`while [ ! -f '${info.directory}/continue' ]; do sleep 0.1; done; printf installed`;
 if(name.startsWith('credit-mint-collection-')||name.startsWith('credit-mint-verification-')){
  const verifying=name.startsWith('credit-mint-verification-');
  const mode=name.slice((verifying?'credit-mint-verification-':'credit-mint-collection-').length);
  await control({inference:{key:state.keys[0].api_key,commands:verifying?[null]:[command,null]}});
   await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');await wait("document.querySelector('[data-requirements-decision=approve]')");await click('[data-requirements-decision=approve]');await wait("!document.querySelector('[data-requirements-decision=approve]')");
  await hold('credit_mint_writer');
  await message({credit_request:{action:'new_key',session}});await point('credit_mint_writer');
  await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
  await wait('fixtureReports.at(-1)?.tasks?.[0]?.pending');
  const original=(await report()).tasks[0];assert.equal(original.verifying,verifying);
  let launched=false;
  for(let n=0;n<100&&!launched;n++){launched=(await control({inspect:true})).launches.some(j=>j.job===original.pending.job);if(!launched)await new Promise(r=>setTimeout(r,25));}
  assert.ok(launched);
  state.mintMode=mode;await release('credit_mint_writer');
  await wait(`fixtureReports.at(-1)?.credit_error===${JSON.stringify("Couldn't create this session's inference key.")}`);
  const after=(await workerCall('open','')).tasks[0];
  assert.equal(after.revision,original.revision,'mint failure does not invalidate the running collector');
  assert.deepEqual(after.pending,original.pending);assert.equal(after.requests,original.requests);
  await control({release:true});
  if(!verifying){
   await wait(`fixtureReports.at(-1)?.tasks?.[0]?.pause_reason===${JSON.stringify("Couldn't create this session's inference key.")} && !fixtureReports.at(-1)?.tasks?.[0]?.pending`);
   const paused=(await report()).tasks[0];assert.equal(paused.requests,original.requests,'failure consumes no inference request');
   assert.equal(state.mintCalls,2,'collection does not retry a failed mint');
   state.mintMode='normal';state.onMint=async key=>{await control({inference:{key:key.api_key,commands:[null]}});};
   await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
  }
  await wait("fixtureReports.at(-1)?.tasks?.[0]?.status==='complete'");
  const done=(await report()).tasks[0];assert.equal(done.id,original.id);assert.equal(done.start_session,original.start_session);
  assert.equal(done.requests,original.requests+(verifying?0:1));
  assert.equal(done.verification.length,1);assert.equal(done.verification[0].exit_status,0);
  assert.equal((await control({inspect:true})).launches.filter(j=>j.job===original.pending.job).length,1);
  check(true,'mint failure preserves original collection and independent verification, pausing only a later inference turn');return;
 }
 await control({inference:{key:state.keys.at(-1).api_key,commands:[command,null]}});
 state.onMint=async key=>{await control({inference:{key:key.api_key,commands:[null]}});await new Promise(r=>setTimeout(r,info.relay_spacing_ms+50));};
 await wait('fixtureReports.at(-1)?.tasks?.[0]?.pause_reason');await wait("document.querySelector('[data-requirements-decision=\"approve\"]')");await click('[data-requirements-decision="approve"]');await wait("!document.querySelector('[data-requirements-decision=\"approve\"]')");
 await wait('fixtureReports.at(-1)?.tasks?.[0]?.pending');
 const original=(await report()).tasks[0];
 let launched=false;
 for(let n=0;n<100&&!launched;n++){
  launched=(await control({inspect:true})).launches.some(j=>j.job===original.pending.job);
  if(!launched)await new Promise(r=>setTimeout(r,25));
 }
 assert.ok(launched,'interrupt only after the fixture has recorded this command launch');
 if(name==='credit-lock')await click('#tau-lock');else{if(name==='credit-loss')await evaluate('fixtureWorkers.at(-1).terminate()');await call('Page.reload',{},sessionId);}
 await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
 await new Promise(resolve=>setTimeout(resolve,info.relay_spacing_ms+50));
 await invoke(()=>{document.querySelector('#tau-passphrase').value='durable fixture passphrase';document.querySelector('#tau-unlock').click();});
 await wait('fixtureReports.at(-1)?.tasks?.[0]?.pending');assert.equal(state.mintCalls,1,'pending collection before fresh mint');
 await control({verify:true});await control({release:true});
 await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());
 await wait("fixtureReports.at(-1)?.tasks?.[0]?.status==='complete'");
 const restored=(await report()).tasks[0];assert.equal(restored.id,original.id);assert.equal(restored.start_session,original.start_session);assert.equal(state.mintCalls,2);
 const seen=await control({inspect:true});assert.equal(seen.launches.filter(j=>j.job===original.pending.job).length,1);
 check(true,'credit unlock restores account, collects the original job first and mints without typing');
}
