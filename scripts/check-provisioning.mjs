import assert from 'node:assert/strict';
import {fixtureInvoice, fixturePaymentId} from './lightning-fixture.mjs';
import {minimum} from './completion-page.mjs';
import {purchaseSnapshot} from './layout-page.mjs';
const layoutProof=process.env.TAU_LAYOUT_PROOF==='1';
import {createServer} from 'node:https';
import {createConnection, createServer as tcpServer} from 'node:net';
import {setTimeout as networkDelay} from 'node:timers/promises';
import {readFile, writeFile, mkdtemp, rm, mkdir, open, rename} from 'node:fs/promises';
import {spawn, spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {basename, dirname, join, resolve} from 'node:path';
import {digest, publicIdentity, verifyRequest, acceptRequest, IdenticalReplay, fixtureAuthorization, signatureForms} from './provisioning-protocol.mjs';
import {banner, closeBrowser, fixtureAddresses, localBrowserDirectory, localBrowserFlags, requireFixtureExit, serveLocalLink, stopFixture} from './local-fixture.mjs';
import {OptionError, ed25519Line, machineHostKey, parseServeOptions} from './serve-options.mjs';
import {MODEL_SCRIPT_BYTES, ModelScriptError, parseModelScript} from './model-script.mjs';
import {CONVERSATION_SCRIPT_BYTES, ConversationScriptError, conversationResponse, fixedConversationReply, isConversation, lastUserText, parseConversationScript} from './conversation-replies.mjs';
import {creditId, defaultKey, fixtureCredit} from './credit-page.mjs';
import {fixtureAssetType, readLiveAsset} from './live-www.mjs';
import {distroReply} from './distro-replies.mjs';

const scenario=process.argv[2]??'fixed';
// Pass the tracer web build from the published first candidate to the same-profile upgrade check.
const upgradeFrom = scenario === 'rc-upgrade' ? process.argv[3] : null;
if (scenario === 'rc-upgrade' && !upgradeFrom) throw Error('Usage: check-provisioning.mjs rc-upgrade RC1_TRACER_WEB_DIR');
let upgraded = false;
const impaired = scenario === 'rc-network' ? process.argv[3] : null;
if (scenario === 'rc-network' && !['browser-relay', 'relay-server', 'browser-inference'].includes(impaired)) {
  throw Error('Usage: check-provisioning.mjs rc-network browser-relay|relay-server|browser-inference');
}

// A disposable loopback link. A slower chunk every fifth write models a transient stall,
// and a cut closes both TCP ends. TLS and SSH still run between their usual endpoints.
let link, linkExit, upstreamPort, cut = false, faultApplied = false, delayed = 0, stalled = 0, refused = 0;
const linkSockets = new Set();
async function openLink() {
  const netem = process.env.FARSEED_TEST_LINK_DIR;
  const connect = () => createConnection(upstreamPort, '127.0.0.1');
  if (netem) {
    linkExit = tcpServer(client => {
      const upstream = connect();
      for (const socket of [client, upstream]) {
        linkSockets.add(socket);
        socket.on('error', () => { client.destroy(); upstream.destroy(); });
        socket.on('close', () => { linkSockets.delete(socket); client.destroy(); upstream.destroy(); });
      }
      client.pipe(upstream).pipe(client);
    });
    linkExit.listen(join(netem, 'exit'));
    await once(linkExit, 'listening');
  }
  link = tcpServer(client => {
    if (cut || !upstreamPort) {
      if (cut) refused++;
      client.destroy();
      return;
    }
    const upstream = netem ? createConnection(join(netem, 'entry')) : connect();
    for (const socket of [client, upstream]) {
      linkSockets.add(socket);
      socket.on('close', () => { linkSockets.delete(socket); client.destroy(); upstream.destroy(); });
    }
    const copy = async (from, to) => {
      for await (const chunk of from) {
        const stall = ++delayed % 5 === 0;
        if (stall) stalled++;
        await networkDelay(stall ? 280 : 35);
        if (to.destroyed) return;
        if (!to.write(chunk)) await once(to, 'drain');
      }
      to.end();
    };
    void Promise.all([copy(client, upstream), copy(upstream, client)]).catch(() => {
      client.destroy();
      upstream.destroy();
    });
  });
  link.listen(0, '127.0.0.1');
  await once(link, 'listening');
  return link.address().port;
}
const serving = scenario === 'serve';
if (!serving && process.argv.slice(3).some(option => option.startsWith('--public-'))) {
  console.error('Public endpoints apply only to serve.');
  process.exit(2);
}
let serveOptions = null;
if (serving) {
  try {
    serveOptions = parseServeOptions(process.argv.slice(3));
  } catch (error) {
    if (!(error instanceof OptionError)) throw error;
    console.error(`serve: ${error.message}`);
    process.exit(2);
  }
}
// With --machine-ssh the purchased machine is outside the fixture, on loopback.
const machineSsh = serveOptions?.machine_ssh ?? null;
const devLab = Boolean(machineSsh && serveOptions.machine_user === 'farseed' && process.env.TAU_DEV_LAB === '1');
// --credit, --custom-offer and --extra-page-origin (serve only).
const serveCredit = serveOptions?.credit === true;
const serveCustomOffer = serveOptions?.custom_offer === true;
const extraPageOrigin = serveOptions?.extra_page_origin ?? null;
const publicPageOrigin = serveOptions?.public_page_origin ?? null;
const publicProviderOrigin = serveOptions?.public_provider_origin ?? null;
const publicRelayUrl = serveOptions?.public_relay_url ?? null;
const liveWww = serveOptions?.live_www === true;
// The credit scenarios' fixture as a stand-in credit service, and its settlement terms: a credit
// invoice stays payable for 15 minutes and a settled sat buys 0.001 USD of credit.
const credit = serveCredit ? fixtureCredit({standIn: true}) : null;
const CREDIT_INVOICE_SECONDS = 900, CREDIT_USD_PER_SAT = 0.001;
if (credit) credit.state.invoiceLifetime = CREDIT_INVOICE_SECONDS;
const creditModelRequests = {};
// The placed voice tree (`scripts/build-web.sh voice`): only the files its manifest lists are served.
let voiceManifest;
const voiceTypes = {'.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json',
  '.md': 'text/plain; charset=utf-8', '.txt': 'text/plain; charset=utf-8'};
async function voiceAsset(name) {
  voiceManifest ??= readFile('dist/voice/manifest.json', 'utf8')
    .then(text => new Set([...JSON.parse(text).files.map(file => file.path),
      'manifest.json', 'README.md', 'espeak-ng/SOURCE.md', 'espeak-ng/COPYING']), () => new Set());
  if (!(await voiceManifest).has(name)) return null;
  const data = await readFile(join('dist/voice', name));
  return {data, type: voiceTypes[name.slice(name.lastIndexOf('.'))] ?? (name.endsWith('COPYING') ? 'text/plain; charset=utf-8' : 'application/octet-stream')};
}
let creditServer = null;
if (machineSsh) {
  // The page's own host-key rule, before anything starts: a key it would refuse never gets published.
  const checked = spawnSync(process.env.TAU_POC_TRACER ?? 'target/debug/tracer', ['check-host-key', serveOptions.machine_host_key],
    {encoding:'utf8', stdio:['ignore', 'pipe', 'ignore']});
  if (checked.status !== 0 || checked.stdout.trim() !== machineHostKey(serveOptions.machine_host_key).fingerprint_sha256) {
    console.error('serve: --machine-host-key is not an Ed25519 host key the page accepts');
    process.exit(2);
  }
}
const lostInvoiceJourney = scenario === 'lost-invoice-quote-reload';
const invoiceExpiryDisplay = scenario === 'invoice-expiry-display';
const refusedInvoice = scenario === 'refused-invoice-reload';
const customSizes = scenario === 'custom-sizes';
const localJourney = customSizes || serving || Boolean(upgradeFrom || impaired) || (!layoutProof && (scenario === 'fixed' || scenario === 'restored-rental' || lostInvoiceJourney || invoiceExpiryDisplay || refusedInvoice));
// The Standard AI Bundle in the lab: offline probes stand in for the official installers.
const distroLab = devLab && process.env.TAU_DEV_LAB_BUNDLE === 'distros';
const bundleLab = distroLab || (devLab && process.env.TAU_DEV_LAB_BUNDLE === '1');
const bundleTools = {Hermes:['hermes','hermes'], OpenClaw:['openclaw','openclaw'], 'Claude Code':['claude-code','claude'],
  Codex:['codex','codex'], Antigravity:['antigravity','agy'], 'T3 Code':['t3code','t3']};
const setupCommand = devLab ? 'systemctl enable --now demo-harness.service' : localJourney
  ? (await readFile(new URL('../tracer/testdata/reproduction-setup.sh', import.meta.url), 'utf8')).trimEnd() : 'true';
const declaration = structuredClone(minimum);
if (bundleLab) {
  for (const name of ['hermes', 'openclaw', 't3code']) declaration.services.push({name,scope:{kind:'system'},lifecycle:'enabled-survives-reboot'});
  for (const port of [3773, 8787, 18789]) declaration.listeners.inbound.push({proto:'tcp',port,from:'none'});
} else if (localJourney) {
  declaration.listeners.inbound.push({proto:'tcp',port:8080,from:'none'});
  declaration.services.push({name:devLab?'demo-harness':'fixture-service',scope:{kind:'system'},lifecycle:'enabled-survives-reboot'});
}
// The bundle lab's scripted turns: the next command not yet run, then done.
function bundleReply(goal, ran, exec, done, outcome) {
  const next = commands => { const command = commands.find(command => !ran(command)); return command ? exec(command) : done; };
  if (goal.startsWith('Diagnose broken services or configuration')) {
    const inspect = 'cat /home/farseed/.hermes/config.yaml && (systemctl is-active hermes.service || true)';
    const diagnosis = ran(inspect);
    if (!diagnosis) return exec(inspect);
    const [setting, state] = (diagnosis.content?.stdout ?? '').trim().split('\n');
    if (setting !== 'model: invalid' && state === 'active') return done;
    const purpose = setting === 'model: invalid'
      ? 'The Hermes configuration names an invalid model. Back up ~/.hermes/config.yaml, set model: farseed-lab and restart hermes.service?'
      : 'The Hermes configuration is valid but hermes.service is stopped. Start hermes.service?';
    const decision = outcome('ask_operator', 'purpose', purpose);
    if (!decision) return {tool:'ask_operator', argumentsValue:{purpose, choices:['Approve repair', 'Leave as is']}};
    const repair = setting === 'model: invalid'
      ? "backup=$(mktemp /home/farseed/.hermes/config.yaml.before-repair.XXXXXX) && cp -p /home/farseed/.hermes/config.yaml \"$backup\" && printf '%s\\n' 'model: farseed-lab' > /home/farseed/.hermes/config.yaml && systemctl restart hermes.service"
      : 'systemctl start hermes.service';
    return decision.answer === 'Approve repair' ? next([repair, 'hermes config check']) : done;
  }
  const chosen = Object.entries(bundleTools).filter(([name]) => goal.split('\n', 1)[0].includes(name)).map(([, tool]) => tool);
  const versions = chosen.map(([, command]) => `${command} --version`);
  if (goal.startsWith('Check this machine')) {
    return next(['systemctl status hermes.service', 'systemctl status openclaw.service', 'hermes --version', 'claude --version', 'df -Pk /']);
  }
  if (goal.startsWith('Review these tools')) return next(versions);
  const services = chosen.filter(([id]) => ['hermes', 'openclaw', 't3code'].includes(id)).map(([id]) => `systemctl enable --now ${id}.service`);
  // The goal asks for each tool's own checks: without their results the page does not call the tools installed.
  const settings = ['hermes config check', 'openclaw config validate'].filter(check => chosen.some(([, command]) => check.startsWith(`${command} `)));
  return next([`farseed-lab-install ${chosen.map(([id]) => id).join(' ')}`, ...services, ...versions, ...settings]);
}
function labReply(request, proposing) {
  const [, machine, goal] = /^Machine: ([A-Za-z0-9_-]+)\nGoal: ([\s\S]*)$/.exec(request.messages[1]?.content ?? '') ?? [];
  check(machine, 'lab request names the machine');
  if (proposing) return {tool:'propose_declaration', argumentsValue:{machine,declaration}};
  const exec = command => ({tool:'exec', argumentsValue:{machine,command}});
  const done = {tool:'done', argumentsValue:{machine}};
  const outcome = (name, field, value) => {
    const call = request.messages.flatMap(message => message.tool_calls ?? [])
      .findLast(call => call.function.name === name && JSON.parse(call.function.arguments)[field] === value);
    const result = call && request.messages.find(message => message.role === 'tool' && message.tool_call_id === call.id);
    return result && JSON.parse(result.content);
  };
  if (distroLab) {
    const results = new Map(request.messages.filter(message => message.role === 'tool').map(message => [message.tool_call_id, JSON.parse(message.content)]));
    const calls = request.messages.flatMap(message => message.tool_calls ?? [])
      .map(call => ({name:call.function.name, arguments:JSON.parse(call.function.arguments), result:results.get(call.id)}));
    return distroReply(goal, calls, exec, done);
  }
  const ran = command => outcome('exec', 'command', command);
  if (bundleLab) return bundleReply(goal, ran, exec, done, outcome);
  if (goal.startsWith('Diagnose broken services or configuration')) {
    const inspect = 'cat /etc/demo-harness/port && (systemctl is-active demo-harness.service || true)';
    const diagnosis = ran(inspect);
    if (!diagnosis) return exec(inspect);
    const [port, state] = (diagnosis.content?.stdout ?? '').trim().split('\n');
    if (port !== 'invalid' && (port !== '8080' || state === 'active')) return done;
    const purpose = port === 'invalid'
      ? 'The port is invalid. Back up /etc/demo-harness/port, set it to 8080 and restart demo-harness.service?'
      : 'The listener is configured on port 8080 but the service is stopped. Start demo-harness.service?';
    const decision = outcome('ask_operator', 'purpose', purpose);
    if (!decision) return {tool:'ask_operator', argumentsValue:{purpose, choices:['Approve repair', 'Leave as is']}};
    const repair = port === 'invalid'
      ? "backup=$(mktemp /etc/demo-harness/port.before-repair.XXXXXX) && cp -p /etc/demo-harness/port \"$backup\" && printf '%s\\n' 8080 > /etc/demo-harness/port && systemctl restart demo-harness.service"
      : 'systemctl start demo-harness.service';
    return decision.answer === 'Approve repair' && !ran(repair) ? exec(repair) : done;
  }
  const command = goal.startsWith('Check this machine') ? 'systemctl status demo-harness.service; df -Pk /'
    : goal.startsWith('Review these tools') ? 'systemctl status demo-harness.service' : setupCommand;
  return ran(command) ? done : exec(command);
}
if(scenario==='protocol-controls'){
  const key='31'.repeat(32),account=publicIdentity(key),url='https://127.0.0.1:12345/api/v1/vm',body=Buffer.from('{"template_id":1}'),accepted=new Map();
  const header=fixtureAuthorization(key,url,'POST',body);
  const event=verifyRequest(header,url,'POST',body,account,accepted);acceptRequest(accepted,event,header,url,'POST',body);
  assert.throws(()=>verifyRequest(header,url,'POST',body,account,accepted),IdenticalReplay);
  for(const args of [[header,url+'?changed','POST',body],[header,url,'GET',body],[header,url,'POST',Buffer.from('{}')],['Nostr !!!',url,'POST',body]]){
    assert.throws(()=>verifyRequest(...args,account,accepted),error=>!(error instanceof IdenticalReplay));
  }
  const tampered=JSON.parse(Buffer.from(header.slice(6),'base64').toString());tampered.sig='00'.repeat(64);
  assert.throws(()=>verifyRequest('Nostr '+Buffer.from(JSON.stringify(tampered)).toString('base64'),url,'POST',body,account,accepted),error=>!(error instanceof IdenticalReplay));
  const alteredEnvelope=JSON.parse(Buffer.from(header.slice(6),'base64').toString());alteredEnvelope.extra='changed';
  assert.throws(()=>verifyRequest('Nostr '+Buffer.from(JSON.stringify(alteredEnvelope)).toString('base64'),url,'POST',body,account,accepted),error=>!(error instanceof IdenticalReplay));
  const fresh=fixtureAuthorization(key,url,'POST',body,'fresh-counter-control');
  assert.doesNotThrow(()=>verifyRequest(fresh,url,'POST',body,account,accepted));
  for(const offset of [-2,2])assert.doesNotThrow(()=>verifyRequest(header,url,'POST',body,account,new Map(),event.created_at+offset));
  for(const offset of [-61,61])assert.throws(()=>verifyRequest(header,url,'POST',body,account,new Map(),event.created_at+offset),error=>!(error instanceof IdenticalReplay));
  const forms=signatureForms(event.sig);assert.deepEqual(forms.map(value=>value.length),[88,128,128]);
  console.log(JSON.stringify({scenario,identicalReplay:1,nonReplayRefusals:6,freshAccepted:1,clockSkewAccepted:2,clockSkewRefused:2,signatureEncodings:3,checks:'passed'}));process.exit(0);
}
const closeScenarios=['close-no-invoice','close-invoice','close-intent','close-soft-deleted','close-404-bodies','close-refresh-paid'];
const closeCase=closeScenarios.includes(scenario);
const readinessScenarios=['readiness-wait','readiness-reload','readiness-reordered'];
const readinessCase=readinessScenarios.includes(scenario);
const scenarios=['invoice-expiry-display','refused-invoice-reload',...readinessScenarios,...closeScenarios,'account-generated','account-lock','account-no-defaults','account-entered','relay-deployment','origin-entry','custom-origin-entry','origin-stale-review','origin-validation','fixed','restored-rental','payment-poll','pending-custody','custom','custom-sizes','lost-create','empty-create','incomplete-create','multiple-create','lost-invoice','empty-invoice','expired-invoice','publication','pre-send-reload','associated-reload','registration','failed-write','credentials','transport','refusals','mismatched-host','multiple-invoice','incomplete-invoice','conflicting-invoice','conflicting-create','popularity','popularity-lost','mismatched-image','fixed-terms','fixed-terms-reload','fixed-config','custom-terms','custom-terms-reload','custom-config','counter-identical','counter-fresh','lifecycle','fixed-unavailable','custom-unavailable','later-image','fixed-config-reload','custom-config-reload','custom-resource','fixed-cpu-direct','custom-cpu-direct','fixed-cpu-lost','custom-cpu-lost','fixed-cpu-later','custom-cpu-later','clock-ahead','custom-clock-behind','clock-lost-behind','custom-clock-lost-ahead','clock-old-evidence','custom-clock-future-evidence','fixed-eur','custom-usd','existing-paid','existing-unpaid','unknown-quote','quote-change','quote-unavailable','lost-invoice-quote-reload','signature-encodings','approval-authority','custom-caps-mismatched','custom-caps-missing','custom-caps-lost-mismatched','custom-caps-lost-missing','custom-caps-later','custom-caps-matching','custom-caps-network','custom-caps-uncapped','missing-limits','fixed-caps-mismatched','fixed-caps-missing','custom-deadline-headers','custom-deadline-body','custom-deadline-inside','custom-deadline-clock','fixed-transfer-direct','fixed-transfer-lost','fixed-transfer-later','custom-transfer-direct','custom-transfer-lost','custom-transfer-later'];
if(scenario==='list'){console.log(JSON.stringify(scenarios));process.exit(0);}
if(!serving && !upgradeFrom && !impaired && !scenarios.includes(scenario))throw Error('unknown provisioning case');
const deadlineCase=scenario.startsWith('custom-deadline-');
const deadlineInside=scenario==='custom-deadline-inside';
let responseDelay=0,responseAborts=0,deadlineMeasurement=null;
const transferCase=scenario.match(/^(fixed|custom)-transfer-(direct|lost|later)$/);
const transferPhase=transferCase?.[2];
let transferBad=Boolean(transferCase&&transferPhase!=='later'),transferChecks=0;
const capsCase=scenario.startsWith('custom-caps-')||scenario.startsWith('fixed-caps-');
const capsLater=scenario==='custom-caps-later';
let inheritedCapChecks=0,missingLimitsRefusals=0;
let capsVariant=scenario.endsWith('missing')?'missing':'mismatched',capsBad=capsCase&&!capsLater&&!['custom-caps-matching','custom-caps-network'].includes(scenario);
const originCase=scenario.includes('origin-')||closeCase;
const cpuCase=scenario.match(/^(fixed|custom)-cpu-(direct|lost|later)$/);
const cpuPhase=cpuCase?.[2];
let cpuVariant=scenario==='custom-cpu-direct'?'arch-missing':'arch';
const cpuVariants=['arch','arch-missing','mfg','mfg-missing','features','features-missing'];
const providerOffsetSeconds=scenario.includes('clock')?(scenario.endsWith('ahead')?2:scenario.endsWith('behind')?-2:0):0;
const creationOffsetSeconds=scenario.endsWith('old-evidence')?-90:scenario.endsWith('future-evidence')?180:0;
let readinessClock=null,readinessState=null,reverseKeys=false;const readinessNonces=new Set();let readinessAuthorizations=0;
const providerNow=()=>(readinessClock??Date.now())+providerOffsetSeconds*1000;
const planCurrency=scenario.endsWith('-eur')?'EUR':scenario.endsWith('-usd')?'USD':'BTC';
const periodSeconds=scenario==='calendar-period'||planCurrency!=='BTC'?2678400:2592000;
const existingHistory=scenario==='existing-paid'||scenario==='existing-unpaid';
const unknownQuote=scenario==='unknown-quote';

const secret='31'.repeat(32), other='32'.repeat(32), inference='fixture~inference~key~482700';
const deploymentRelay='35'.repeat(32);
const useDeploymentRelay = localJourney || scenario === 'relay-deployment';
const relayForms=[...new Set([Buffer.from(deploymentRelay,'hex').toString(),deploymentRelay,deploymentRelay.toUpperCase(),
  ...[Buffer.from(deploymentRelay,'hex'),Buffer.from(deploymentRelay),Buffer.from(deploymentRelay.toUpperCase())].flatMap(bytes=>[bytes.toString('hex'),bytes.toString('hex').toUpperCase(),bytes.toString('base64'),bytes.toString('base64').replace(/=+$/,''),bytes.toString('base64url')])])];
const enteredAccount=['account-entered','origin-validation','credentials','pending-custody','counter-fresh'].includes(scenario);
let account=enteredAccount?publicIdentity(secret):null;
const used=new Map(), counts={}, replays={}, effects={}, refusals={}, errors=[], authForms=new Set(), dispatches=[];
let browser,socket,provider,alternateProvider,page,fixture,temp;let defaultsReads=0;let alternateContacts=0,allowedAlternateContacts=0,originChecks=0;const fixtureTimers=new Set();
await mkdir('target',{recursive:true});
temp=await mkdtemp(process.env.TMPDIR?join(process.env.TMPDIR,'provisioning-'):resolve('target/provisioning-'));
const check=(condition,label)=>assert.ok(condition,label);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const image={id:3,distribution:'archlinux',flavour:'base',version:'rolling',release_date:'2026-10-01T00:00:00Z',cpu_arch:'x86_64',default_username:machineSsh?serveOptions.machine_user:'arch',encrypted:false,popularity:0.1};
const region={id:1,name:'Dublin fixture',country_code:'IE',company_id:1};
const london={id:2,name:'London fixture',country_code:'GB',company_id:1};
const cost={id:1,name:'Monthly',currency:planCurrency,amount:planCurrency==='BTC'?1000000:1200,other_price:[],interval_amount:1,interval_type:'month'};
const fixed={limits:{},id:1,name:'Small fixed fixture',created:'2026-01-01T00:00:00Z',cpu:1,memory:1073741824,disk_size:10737418240,disk_type:'ssd',disk_interface:'scsi',cpu_arch:'x86_64',cpu_mfg:'amd',cpu_features:['AVX2','AES'],cost_plan:cost,region};
const custom={limits:{},id:2,name:'Custom fixture',region:london,cpu_arch:'x86_64',cpu_mfg:'amd',cpu_features:['AVX2','AES'],min_cpu:1,max_cpu:8,min_memory:1073741824,max_memory:8589934592,disks:[{min_disk:10737418240,max_disk:107374182400,disk_type:'ssd',disk_interface:'scsi'}],interval_amount:1,interval_type:'month',transfer:{min:100,max:2000,default:500},network:{min:100,max:1000,default:500}};
if(capsCase)(scenario.startsWith('custom-')?custom:fixed).limits=scenario==='custom-caps-uncapped'?{}:{cpu_limit:0.5,disk_iops_read:5000,disk_iops_write:2500,disk_mbps_read:500,disk_mbps_write:250,network_mbps:1000};
if(scenario==='missing-limits'){delete fixed.limits;delete custom.limits;}
const resources={pricing_id:2,cpu:2,memory:2147483648,disk:21474836480,disk_type:'ssd',disk_interface:'scsi',ip4_count:1,ip6_count:0,transfer_gb:500,network_mbps:500};
if(transferCase&&scenario.startsWith('custom-')){delete custom.transfer;delete resources.transfer_gb;}
// --custom-offer: the public provider's custom offers in the shape its catalogue gave on a real order
// (public offer data only): a monthly offer the page can order and an hourly one it refuses. A size is
// priced in EUR cents per month, and the first-period Lightning quote converts it to millisats at a
// fixed synthetic rate, with no tax or fee, for the provider's 31-day period.
const publicRegion={id:1,name:'Dublin',country_code:'IE',company_id:1};
const publicCustom={limits:{disk_mbps_read:200,disk_mbps_write:200,network_mbps:1000},id:7,name:'main_2026_2',region:publicRegion,min_cpu:1,max_cpu:46,min_memory:1073741824,max_memory:34359738368,disks:[{min_disk:10737418240,max_disk:536870912000,disk_type:'ssd',disk_interface:'pcie'},{min_disk:107374182400,max_disk:10737418240000,disk_type:'hdd',disk_interface:'sata'}],interval_amount:1,interval_type:'month',transfer:{min:500,max:200000,default:1000},network:{min:1000,max:1000,default:1000},transfer_gb:1000};
const publicCustomHourly={...structuredClone(publicCustom),id:9,name:'main_2026_2_hourly',interval_type:'hour'};
const customOfferFields=['pricing_id','cpu','memory','disk','disk_type','disk_interface','ip4_count','ip6_count','transfer_gb','network_mbps'];
const EUR_CENT_MSAT=10000, PUBLIC_PERIOD_SECONDS=2678400, GIB=1073741824;
let customOfferQuote=null;
// The monthly price of a size of the custom offer, in EUR cents. A size outside the offer is refused.
const customOfferCents=r=>{
  check(r&&typeof r==='object'&&Object.keys(r).every(field=>customOfferFields.includes(field)),'custom size fields');
  check(r.pricing_id===publicCustom.id,'the monthly custom offer');
  const whole=n=>Number.isSafeInteger(n)&&n>=0;
  check(whole(r.cpu)&&r.cpu>=publicCustom.min_cpu&&r.cpu<=publicCustom.max_cpu,'custom CPU count within the offer');
  check(whole(r.memory)&&r.memory>=publicCustom.min_memory&&r.memory<=publicCustom.max_memory,'custom memory within the offer');
  check(whole(r.disk)&&publicCustom.disks.some(d=>d.disk_type===r.disk_type&&d.disk_interface===r.disk_interface&&r.disk>=d.min_disk&&r.disk<=d.max_disk),'custom disk within one of the offer disks');
  check(r.ip4_count===1&&(r.ip6_count===0||r.ip6_count===1),'one IPv4 address and at most one IPv6 address');
  for(const [field,range] of [['transfer_gb','transfer'],['network_mbps','network']]){
    check(r[field]===undefined||(whole(r[field])&&r[field]>=publicCustom[range].min&&r[field]<=publicCustom[range].max),'custom '+field+' within the offer');
  }
  return 200*r.cpu+Math.ceil(150*r.memory/GIB)+Math.ceil(r.disk/GIB*(r.disk_type==='ssd'?4:1));
};
let purged=false,missingMode='decoded',missingPayment=true,paymentMarks=0,accountsCreated=0;
let machines=[],payments=[],hostKey,ecdsaHostKey,hostPin,fixtureInfo,publication=scenario!=='publication'&&!readinessCase,paid=scenario==='existing-paid',changePrice=false,changeConfig=false,popularityDrift=false,heldProviderResponse=null,failCatalogue=false,raiseMinimum=false,selectedResources=resources,echo=null,echoSignatureMode=null,heldSignatureEcho=null,quoteVersion=0,quoteResponseMode=unknownQuote?'missing':null,unavailableQuote=false,cpuBad=Boolean(cpuCase&&cpuPhase!=='later'),transport=null,modelCalls=0;
const iso=()=>new Date(providerNow()).toISOString();
const count=route=>counts[route]??0;
const effect=route=>effects[route]=(effects[route]??0)+1;
const isCustom=scenario==='custom'||scenario.startsWith('custom-');
const lostCreate=transferPhase==='lost'||scenario.includes('caps-lost-')||cpuPhase==='lost'||scenario.includes('clock-lost')||['lost-create','empty-create','incomplete-create','multiple-create','conflicting-create','popularity-lost','mismatched-image'].includes(scenario);
const lostInvoice=['close-intent','lost-invoice-quote-reload','lost-invoice','empty-invoice','multiple-invoice','incomplete-invoice','conflicting-invoice'].includes(scenario);
const createRoute='POST /api/v1/vm'+(isCustom?'/custom-template':'');
const invoiceRoute='GET /api/v1/vm/11/renew?method=lightning&intervals=1';
const createRoutes=['POST /api/v1/vm','POST /api/v1/vm/custom-template'];
const mutationRoutes=['POST /api/v1/ssh-key',...createRoutes,invoiceRoute];
const mutationDispatches=()=>Object.fromEntries(mutationRoutes.map(route=>[route,dispatches.filter(d=>d.method+' '+d.path===route).length]));
const enforceCounts=()=>{for(const route of mutationRoutes){check((mutationDispatches()[route]??0)<=1,'at most one application dispatch per durable intent: '+route);check((effects[route]??0)<=1,'at most one accepted mutation per durable intent: '+route);}check(createRoutes.reduce((n,route)=>n+(mutationDispatches()[route]??0),0)<=1,'at most one application dispatch across create routes for the durable create intent');check(createRoutes.reduce((n,route)=>n+(effects[route]??0),0)<=1,'at most one accepted effect across create routes for the durable create intent');};
const policySource = liveWww
  ? spawnSync('git', ['show', 'HEAD:www/index.html'], {encoding: 'utf8'})
  : {status: 0, stdout: await readFile('www/index.html', 'utf8')};
check(policySource.status === 0, 'fixture policy source is readable');
const requiredCsp = policySource.stdout.match(/<meta http-equiv="Content-Security-Policy"[^>]*>/)[0];
const pagePolicy = requiredCsp.match(/content="([^"]+)"/)[1];
const makeVm=(body,customOrder)=>({id:11,subscription_id:21,expires:null,created:new Date(providerNow()+creationOffsetSeconds*1000).toISOString(),mac_address:'02:00:00:00:00:01',image:{...image,popularity:popularityDrift?0.1001:image.popularity},template:customOrder?{...fixed,id:91,cpu:body.cpu,memory:body.memory,disk_size:body.disk,region:london,ip4_count:body.ip4_count,ip6_count:body.ip6_count,transfer_gb:body.transfer_gb,limits:{...(custom.limits??{}),network_mbps:body.network_mbps}}:structuredClone(fixed),ssh_key:{id:7,name:'tau-0',created:iso()},ip_assignments:[{id:1,ip:'192.0.2.10/24',gateway:'192.0.2.1'}],status:{timestamp:Math.floor(providerNow()/1000),state:'running',cpu_usage:0,mem_usage:0,uptime:1,net_in:0,net_out:0,disk_write:0,disk_read:0},auto_renewal_enabled:true,max_prepay_days:365,host_ssh_keys:publication?publishedHostKeys():[]});
// A machine of the custom offer: the ordered size, the offer's region and caps (a chosen network
// speed replaces that cap), the price as its cost plan, and one address per ordered family.
const customOfferVm=(body,cents)=>{
  const vm=makeVm(body,true);
  vm.template={...vm.template,name:'Custom size',disk_type:body.disk_type,disk_interface:body.disk_interface,
    region:structuredClone(publicRegion),cost_plan:{id:91,name:'Custom size',currency:'EUR',amount:cents,other_price:[],interval_amount:1,interval_type:'month'},
    limits:{...publicCustom.limits,...(body.network_mbps===undefined?{}:{network_mbps:body.network_mbps})}};
  if(body.transfer_gb===undefined)delete vm.template.transfer_gb;
  if(body.ip6_count===1)vm.ip_assignments.push({id:2,ip:'2001:db8::10/64',gateway:'2001:db8::1'});
  return vm;
};
const returnedTemplate=template=>{
  const returned={...template,cpu_features:['AES','AVX2','SSE2']};
  if(transferBad)returned.transfer_gb=1;
  if(capsBad){returned.limits=capsVariant==='missing'?{network_mbps:template.limits.network_mbps}:{...template.limits,cpu_limit:0.25,disk_iops_read:2500};}
  if(!cpuBad)return returned;
  const field=cpuVariant.startsWith('arch')?'cpu_arch':cpuVariant.startsWith('mfg')?'cpu_mfg':'cpu_features';
  if(cpuVariant.endsWith('-missing'))delete returned[field];
  else returned[field]=field==='cpu_arch'?'arm64':field==='cpu_mfg'?'intel':['SSE2'];
  return returned;
};
const responseVm=vm=>({...vm,status:readinessState?{...vm.status,state:readinessState}:vm.status,template:returnedTemplate(vm.template),image:{...vm.image,popularity:popularityDrift?0.1001:vm.image.popularity},host_ssh_keys:publication?(reverseKeys?publishedHostKeys().reverse():publishedHostKeys()):[]});
const renewalQuote=()=>customOfferQuote?{...customOfferQuote}:({amount:quoteVersion?1000000*(quoteVersion+1):changePrice&&planCurrency==='BTC'?2000000:1000000,tax:230000,processing_fee:10000,currency:'BTC',time:periodSeconds});
const nanoseconds=ms=>new Date(ms).toISOString().replace(/\.\d{3}Z$/,'.999999999Z');
const databasePayment=p=>({...p,created:p.created.replace(/\.\d+Z$/,'Z'),expires:p.expires.replace(/\.\d+Z$/,'Z')});
const makePayment = (id = fixturePaymentId) => {
  const now = providerNow();
  const lifetime = scenario === 'expired-invoice' || scenario === 'close-invoice' ? 1 : 86400;
  const terms = renewalQuote();
  return {
    id, vm_id: 11, created: nanoseconds(now), expires: nanoseconds(now + lifetime * 1000),
    ...terms, is_paid: paid, is_upgrade: false,
    data: {lightning: refusedInvoice ? 'lnbc1legacyinvoice' : fixtureInvoice(id, Math.ceil((terms.amount + terms.tax) / 1000) * 1000,
      Math.floor(now / 1000), invoiceExpiryDisplay ? lifetime - 120 : lifetime)},
  };
};
const syntheticHostKey=(keyType,fields)=>{
  const blob=Buffer.concat([Buffer.from(keyType),...fields].map(field=>{const bytes=Buffer.from(field),length=Buffer.alloc(4);length.writeUInt32BE(bytes.length);return Buffer.concat([length,bytes]);}));
  return {key_type:keyType,public_key:blob.toString('base64'),fingerprint_sha256:'SHA256:'+digest(blob).toString('base64url').replace(/-/g,'+').replace(/_/g,'/')};
};
const publishedHostKeys=()=>[
  ecdsaHostKey,
  hostKey,
  syntheticHostKey('ssh-rsa',[Buffer.from([1,0,1]),Buffer.concat([Buffer.from([0]),Buffer.alloc(256,0xb1)])]),
];
const watchdog=serving?undefined:setTimeout(()=>{
  if(browser?.exitCode===null&&browser.signalCode===null)browser.kill('SIGKILL');
  if(localJourney&&fixture?.exitCode===null&&fixture.signalCode===null)fixture.kill('SIGKILL');
},240000);
qualification: try {
  if (upgradeFrom) {
    const name = 'pkg/tau_web_bg.wasm';
    const [old, next] = await Promise.all([readFile(join(upgradeFrom, name)), readFile(join('dist/tracer', name))]);
    check(!old.equals(next), 'the upgrade must load two different web builds');
  }
  const cert=join(temp,'cert.pem'),key=join(temp,'key.pem');
  check(spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],{stdio:'ignore'}).status===0,'isolated certificate creation');
  const tls={key:await readFile(key),cert:await readFile(cert)};
  const pem=spawnSync('openssl',['x509','-in',cert,'-pubkey','-noout'],{encoding:'utf8'});check(pem.status===0,'certificate public key');
  const der=spawnSync('openssl',['pkey','-pubin','-outform','DER'],{input:pem.stdout});check(der.status===0,'certificate public encoding');
  const spki=digest(der.stdout).toString('base64');
  const fixtureArgs = ['poc-fixtures'];
  const linkPort = impaired ? await openLink() : null;
  const relayProxy = impaired === 'browser-relay' ? `wss://127.0.0.1:${linkPort}/` : null;
  if (serving) {
    fixtureArgs.push('serve');
    if (machineSsh) fixtureArgs.push('--machine-ssh', machineSsh);
    if (publicRelayUrl) fixtureArgs.push('--relay-alias', publicRelayUrl);
  } else if (relayProxy) fixtureArgs.push('serve', '--relay-alias', relayProxy);
  else if (localJourney) fixtureArgs.push('purchase');
  fixture=spawn(process.env.TAU_POC_TRACER ?? 'target/debug/tracer',fixtureArgs,{stdio:['pipe','pipe','inherit']});
  const lines=createInterface({input:fixture.stdout}),responses=[],pending=[];
  lines.on('line',line=>{const value=JSON.parse(line),r=pending.shift();r?r(value):responses.push(value);});
  const read=()=>responses.length?Promise.resolve(responses.shift()):new Promise(r=>pending.push(r));
  const control=async value=>{fixture.stdin.write(JSON.stringify(value)+'\n');return read();};
  fixtureInfo=await read();await control({provisioning:true});
  if (relayProxy) {
    upstreamPort = Number(new URL(fixtureInfo.relay).port);
    fixtureInfo.relay = relayProxy;
  } else if (impaired === 'relay-server') {
    upstreamPort = fixtureInfo.port;
    check((await control({ssh_proxy_port: linkPort})).proxy_installed, 'the relay dials the impaired loopback link');
  }
  if (localJourney) await control({reads:{active:'inactive',enabled:'disabled'}});
  if (serving && machineSsh) await control({relay_pass:publicIdentity(deploymentRelay)});
  const markPaid = () => {
    check(payments.length === 1 && !paid, 'mark the one synthetic invoice paid once');
    paid = true;
    paymentMarks++;
  };
  const [algorithm,blob]=fixtureInfo.host_key.split(' ');hostPin=fixtureInfo.pin;hostKey={key_type:algorithm,public_key:blob,fingerprint_sha256:hostPin};
  const [ecdsaType,ecdsaBlob]=fixtureInfo.ecdsa_host_key.split(' ');
  ecdsaHostKey={key_type:ecdsaType,public_key:ecdsaBlob,fingerprint_sha256:'SHA256:'+digest(Buffer.from(ecdsaBlob,'base64')).toString('base64').replace(/=+$/,'')};
  if (machineSsh) {
    // Publish the machine's own host key, its fingerprint computed from the key bytes.
    hostKey = machineHostKey(serveOptions.machine_host_key);
    hostPin = hostKey.fingerprint_sha256;
  }
  // Publish the app's registered public key for a machine outside the fixture: a complete
  // file, mode 0644, replaced in one rename.
  const writeAuthorizedKey = async key => {
    const path = serveOptions.authorized_key_out;
    const temporary = join(dirname(path), `.${basename(path)}.${randomBytes(8).toString('hex')}.tmp`);
    const handle = await open(temporary, 'wx', 0o644);
    try {
      await handle.writeFile(key + '\n');
      await handle.chmod(0o644);
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await rename(temporary, path);
    } catch (error) {
      await rm(temporary, {force: true});
      throw error;
    }
    console.log(`Fixture wrote the registered SSH public key to ${path}`);
  };
  let modelScript = null;
  let conversationScript = null;
  let conversationRequests = 0;
  let creditHandler;
  const pageCaller = origin => typeof origin === 'string' && (origin === pageOrigin || origin === publicPageOrigin);
  const providerHandler=async(req,res)=>{
    if (publicProviderOrigin && creditHandler && !req.url.startsWith('/api/') && req.url !== '/inference') {
      return creditHandler(req, res);
    }
    if(req.socket.localPort!==provider.address().port)alternateContacts++;
    const requestOrigin=publicProviderOrigin ?? `https://127.0.0.1:${req.socket.localPort}`;
    const route=req.method+' '+req.url;counts[route]=count(route)+1;
    try {
      const chunks=[];for await(const chunk of req)chunks.push(chunk);const body=Buffer.concat(chunks);
      const callerOrigin = req.headers.origin;
      check(pageCaller(callerOrigin) || callerOrigin === extraPageOrigin,'actual cross-origin fetch Origin');
      check(!req.headers.cookie,'provider cookies omitted');
      res.setHeader('Access-Control-Allow-Origin',callerOrigin);res.setHeader('Vary','Origin');
      if(req.method==='OPTIONS'){
        check(req.headers['access-control-request-headers']?.includes('authorization'),'actual authorization preflight');
        res.setHeader('Access-Control-Allow-Methods','GET,POST');res.setHeader('Access-Control-Allow-Headers','authorization,content-type');res.writeHead(204).end();return;
      }
      if(req.url==='/inference') {
        // With --credit, a key the credit stand-in minted also reaches the stand-in model until it is deleted.
        const creditKey=serveCredit?credit.state.keys.find(key=>req.headers.authorization==='Bearer '+key.api_key):undefined;
        if(creditKey?.deleted_at){
          console.log(`Fixture model request refused: credit key ${creditKey._id} was deleted`);
          res.writeHead(401,{'Content-Type':'application/json'}).end(JSON.stringify({error:{message:'API key expired'}}));return;
        }
        const request=JSON.parse(body);const encoded=JSON.stringify(request);
        // A conversation turn has no session to mint a key for: it may use the credit account's own key.
        const accountKey=serveCredit&&isConversation(request)&&req.headers.authorization==='Bearer '+defaultKey;
        check(creditKey||accountKey||req.headers.authorization==='Bearer '+inference,'inference fixture authorization');
        const creditSecrets=serveCredit?[creditId,defaultKey,...credit.state.keys.map(key=>key.api_key)]:[];
        for(const value of [secret,other,...authForms,...creditSecrets,...(scenario==='relay-deployment'?relayForms:[])])check(!encoded.includes(value),'no provider or deployment relay credential in model context');
        if (isConversation(request)) {
          conversationRequests++;
          const holder = accountKey ? 'the credit account key' : creditKey ? `credit key ${creditKey._id}` : 'the synthetic inference key';
          console.log(`Fixture conversation request ${conversationRequests} with ${holder}: ${JSON.stringify(lastUserText(request).slice(0, 160))}`);
          let reply = fixedConversationReply(request);
          if (conversationScript) {
            reply = conversationScript.replies[conversationScript.next];
            if (!reply) {
              console.log('Fixture conversation script exhausted; conversation request refused');
              res.writeHead(409, {'Content-Type':'application/json'}).end(JSON.stringify({error:{message:'the fixture conversation script is exhausted'}}));
              return;
            }
            conversationScript.next++;
            console.log(`Fixture conversation script reply ${conversationScript.next} of ${conversationScript.replies.length}: ${reply.refuse ? 'refuse ' + reply.refuse : reply.proposed_action ?? 'speak'}`);
          }
          if (reply.refuse === 'credit') {
            // The credit ran out: the balance reads zero and the model refuses payment.
            if (serveCredit) credit.state.balance = 0;
            res.writeHead(402, {'Content-Type':'application/json'}).end(JSON.stringify({error:{message:'insufficient balance'}}));return;
          }
          if (reply.refuse === 'down') {res.writeHead(503, {'Content-Type':'application/json'}).end(JSON.stringify({error:{message:'unavailable'}}));return;}
          if (reply.refuse === 'key') {res.writeHead(403, {'Content-Type':'application/json'}).end(JSON.stringify({error:{message:'this key may not use this model'}}));return;}
          res.setHeader('Content-Type','application/json');res.end(JSON.stringify(conversationResponse(reply)));return;
        }
        if(creditKey){creditModelRequests[creditKey._id]=(creditModelRequests[creditKey._id]??0)+1;console.log(`Fixture model request ${creditModelRequests[creditKey._id]} with credit key ${creditKey._id}`);}
        const proposing=request.tools.length===1&&request.tools[0].function.name==='propose_declaration';
        if (impaired && !faultApplied && !proposing && modelCalls > 0) {
          faultApplied = cut = true;
          for (const socket of linkSockets) socket.destroy();
          if (impaired === 'browser-inference') return;
        }
        if (upgradeFrom && !upgraded && !proposing && modelCalls > 0) {
          res.destroy();
          return;
        }
        let tool,argumentsValue;
        if (modelScript) {
          // A set script answers in order, once each, whatever the page offers.
          const reply = modelScript.replies[modelScript.next];
          if (!reply) {
            console.log(`Fixture model script exhausted after ${modelScript.replies.length} replies; model request refused`);
            res.writeHead(409, {'Content-Type':'application/json'}).end(JSON.stringify({error:{message:
              'the fixture model script is exhausted; set a new script for the next session'}}));
            return;
          }
          modelScript.next++;modelCalls++;tool=reply.tool;
          argumentsValue=tool==='propose_declaration'?{machine:'machine-a',declaration:reply.declaration??declaration}
            :tool==='exec'?{machine:'machine-a',command:reply.command}:{machine:'machine-a'};
          console.log(`Fixture model script reply ${modelScript.next} of ${modelScript.replies.length}: ${tool}`);
        } else if (devLab) {
          ({tool, argumentsValue} = labReply(request, proposing));
          modelCalls++;
        } else {
          tool=proposing?'propose_declaration':modelCalls++===0?'exec':'done';
          argumentsValue=proposing?{machine:'machine-a',declaration}:tool==='exec'?{machine:'machine-a',command:setupCommand}:{machine:'machine-a'};
        }
        res.setHeader('Content-Type','application/json');res.end(JSON.stringify({choices:[{finish_reason:'tool_calls',message:{role:'assistant',content:null,tool_calls:[{id:'call-'+modelCalls,type:'function',function:{name:tool,arguments:JSON.stringify(argumentsValue)}}]}}]}));return;
      }
      const publicKey=JSON.parse(Buffer.from(req.headers.authorization.slice(6),'base64')).pubkey;
      const event=verifyRequest(req.headers.authorization,requestOrigin+req.url,req.method,body,account??publicKey,used,providerNow()/1000);
      if(readinessCase){readinessAuthorizations++;const nonce=event.tags.find(tag=>tag[0]==='nonce')[1];assert.ok(!readinessNonces.has(nonce),'fresh nonce for every authenticated readiness request');readinessNonces.add(nonce);}
      if (account === null) {
        account = event.pubkey;
        accountsCreated++;
      }
      const accept=()=>acceptRequest(used,event,req.headers.authorization,requestOrigin+req.url,req.method,body);
      authForms.add(req.headers.authorization);authForms.add(event.sig);authForms.add(JSON.stringify(event));for(const form of signatureForms(event.sig))authForms.add(form);
      if(failCatalogue&&req.url==='/api/v1/vm/templates'){res.writeHead(503).end();return;}
      if(transport==='delayed'&&req.url==='/api/v1/vm/templates'){heldProviderResponse=()=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify({data:{templates:[fixed],custom_template:[custom]}}));};return;}
      if(transport==='redirect'){res.writeHead(302,{Location:pageOrigin+'/credential-trap'}).end();return;}
      if(transport==='oversized'&&req.url==='/api/v1/vm/templates'){accept();res.end(JSON.stringify({data:{templates:[fixed],custom_template:[custom]},padding:'x'.repeat(262145)}));return;}
      if(transport==='malformed'){res.end('{');return;}
      if(transport==='stall'&&req.url==='/api/v1/vm/templates'){accept();res.writeHead(200,{'Content-Type':'application/json'});const timer=setTimeout(()=>{fixtureTimers.delete(timer);if(!res.destroyed)res.end(JSON.stringify({data:{templates:[fixed],custom_template:[custom]}}));},16000);fixtureTimers.add(timer);return;}
      if(echoSignatureMode!==null&&req.url==='/api/v1/vm/templates'){heldSignatureEcho??=signatureForms(event.sig)[echoSignatureMode];res.setHeader('Content-Type','application/json');res.end(JSON.stringify({data:{templates:[{...fixed,name:heldSignatureEcho}],custom_template:[custom]}}));return;}
      if(echo&&req.url==='/api/v1/vm/templates'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({data:{templates:[{...fixed,name:echo}],custom_template:[custom]}}));return;}
      if(purged && (req.url==='/api/v1/vm/11' || (req.url==='/api/v1/vm/11/payments?limit=100&offset=0' && scenario!=='close-soft-deleted') || (req.url===`/api/v1/payment/${fixturePaymentId}` && missingPayment))){
        accept();
        let output=missingMode==='bare'?'':missingMode==='malformed'?'{':missingMode==='html'?'<html>missing</html>':missingMode==='wrong-type'?JSON.stringify({error:404}):JSON.stringify({error:'Resource not found'});
        if(missingMode==='oversized'||missingMode==='at-bound'){
          const empty=JSON.stringify({error:'Resource not found',padding:''});
          output=JSON.stringify({error:'Resource not found',padding:'x'.repeat(262144-empty.length+(missingMode==='oversized'?1:0))});
          check(Buffer.byteLength(output)===(missingMode==='oversized'?262145:262144),'exact missing response body bound');
        }
        res.writeHead(404,{'Content-Type':'application/json'});res.end(output);return;
      }
      let result;
      const value=body.length?JSON.parse(body):null;
      switch(route){
        case 'GET /api/v1/vm/templates':
          if (customSizes) {
            const {transfer, ...offer} = custom;
            result = {templates: [fixed], custom_template: [{...offer, max_cpu: 9, max_memory: 4739467297,
              network: {min: 1000, max: 1000, default: 1000},
              disks: [{...offer.disks[0], max_disk: 487346307072, disk_interface: 'pcie'}]}]};
            break;
          }
          result={templates:[{...fixed,id:5,name:'Yearly fixture',cost_plan:{...cost,interval_type:'year'}},{...fixed,cpu:changeConfig?2:fixed.cpu,cost_plan:{...cost,amount:changePrice?2000000:cost.amount}},{...fixed,id:4,name:'Hourly fixture',cost_plan:{...cost,interval_type:'hour'}}],custom_template:serveCustomOffer?[publicCustom,publicCustomHourly]:[{...custom,min_cpu:raiseMinimum?3:custom.min_cpu,max_cpu:changeConfig?7:custom.max_cpu}]};break;
        case 'GET /api/v1/image': result=[image,{...image,id:4,encrypted:true}];break;
        case 'POST /api/v1/vm/custom-template/price':
          if(serveCustomOffer){result={currency:'EUR',amount:customOfferCents(value),interval_amount:1,interval_type:'month',other_price:[]};break;}
          assert.deepEqual(value,selectedResources);result={currency:planCurrency,amount:changePrice?2000000:cost.amount,interval_amount:1,interval_type:'month',other_price:[]};break;
        case 'GET /api/v1/account':
          check(localJourney, 'account lookup belongs to the settings-driven fixture');
          result = {}; break;
        case 'POST /api/v1/ssh-key':
          check(value.key_data.startsWith('ssh-ed25519 '),'derived SSH public key');
          check(!value.key_data.includes('PRIVATE'),'no private SSH bytes');
          // A key for the output file must be exactly one Ed25519 public key; only that line is written.
          const publishedKey = serveOptions?.authorized_key_out ? ed25519Line(value.key_data) : null;
          check(!serveOptions?.authorized_key_out || publishedKey, 'one Ed25519 public key for --authorized-key-out');
          if (localJourney) await control({keys:{authorized_keys:value.key_data,relay_pubkey:publicIdentity(deploymentRelay)}});
          if (publishedKey) await writeAuthorizedKey(`${publishedKey.key_type} ${publishedKey.public_key}`);
          result={id:7,name:value.name,created:iso()};accept();effect(route);if(scenario==='registration'){res.destroy();return;}break;
        case 'GET /api/v1/ssh-key':result=[{id:7,name:'tau-0',created:iso()}];break;
        case 'GET /api/v1/vm':
          result=purged?[]:machines.map(responseVm);
          if(['empty-create','pre-send-reload'].includes(scenario))result=[];
          if(scenario==='incomplete-create'&&machines.length)result=[{...responseVm(machines[0]),ssh_key:{id:99,name:'other',created:iso()}}];
          if(scenario==='conflicting-create'&&machines.length)result=[{...responseVm(machines[0]),image:{...image,id:9}}];
          if(scenario==='multiple-create'&&machines.length)result.push({...responseVm(machines[0]),id:12});break;
        case 'POST /api/v1/vm': case 'POST /api/v1/vm/custom-template':
          check(value.image_id===3&&value.ssh_key_id===7,'create exactly approved image and registered SSH key');
          {const {order_id:orderId,...order}=value;check(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(orderId??''),'create carries the saved Order ID');
          if(serveCustomOffer&&req.url.endsWith('custom-template')){
            const {image_id:_image,ssh_key_id:_key,...size}=order;const cents=customOfferCents(size);
            check(!machines.length,'one fixture order');machines.push(customOfferVm(value,cents));
            customOfferQuote={amount:cents*EUR_CENT_MSAT,tax:0,processing_fee:0,currency:'BTC',time:PUBLIC_PERIOD_SECONDS};
            console.log(`Fixture custom order: ${JSON.stringify(size)} at ${cents} EUR cents a month; first-period quote ${customOfferQuote.amount} millisats`);
            accept();effect(route);result=responseVm(machines[0]);break;
          }
          if(req.url.endsWith('custom-template'))assert.deepEqual(order,{...selectedResources,image_id:3,ssh_key_id:7});else assert.deepEqual(order,{template_id:1,image_id:3,ssh_key_id:7});}
          check(!machines.length,'one fixture order');if(scenario==='popularity'||scenario==='popularity-lost')popularityDrift=true;machines.push(makeVm(value,isCustom));if(changePrice)machines[0].template.cost_plan={...cost,amount:2000000};if(changeConfig&&!isCustom)machines[0].template.cpu=2;if(scenario==='mismatched-image')machines[0].image={...image,id:9};accept();effect(route);if(existingHistory)payments.push(makePayment());result=responseVm(machines[0]);
          check(!('payment' in result),'create has no invoice');
          if(lostCreate){res.destroy();return;}break;
        case 'GET /api/v1/vm/11':result=responseVm(machines[0]);break;
        case 'GET /api/v1/vm/12':result={...responseVm(machines[0]),id:12};break;
        case 'GET /api/v1/vm/11/payments?limit=100&offset=0':{let history=payments.map(databasePayment);if(scenario==='empty-invoice')history=[];if(scenario==='multiple-invoice'&&history.length)history.push(databasePayment(makePayment('4b'.repeat(32))));if(scenario==='incomplete-invoice'&&history.length)history=Array.from({length:100},(_,i)=>({...history[0],id:i.toString(16).padStart(4,'0')}));if(scenario==='conflicting-invoice'&&history.length)history[0].vm_id=12;result=history;break;}
        case 'GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1':if(unavailableQuote){res.writeHead(503).end();return;}result=quoteResponseMode==='missing'?{currency:'BTC'}:quoteResponseMode==='malformed'?{...renewalQuote(),time:'unknown'}:renewalQuote();break;
        case 'GET /api/v1/vm/11/renew?method=lightning&intervals=1':
          check(!payments.length||scenario==='counter-fresh','one initial invoice');
          payments.push(makePayment(payments.length ? '4b'.repeat(32) : fixturePaymentId));result=payments.at(-1);accept();effect(route);
          if (lostInvoiceJourney) {
            // Leave an incomplete HTTP response after issuance. A pre-header socket close
            // can instead make the browser automatically replay the apparent GET read.
            res.writeHead(200, {'Content-Type':'application/json'});
            res.write('{"data":', () => {
              const timer = setTimeout(() => {fixtureTimers.delete(timer);res.destroy();}, 50);
              fixtureTimers.add(timer);
            });
            return;
          }
          if(lostInvoice){res.destroy();return;}break;
        case `GET /api/v1/payment/${fixturePaymentId}`:result={...databasePayment(payments[0]),is_paid:paid};break;
        default: throw Error('unapproved provider route');
      }
      accept();res.setHeader('Content-Type','application/json');
      if(responseDelay){
        res.once('close',()=>{if(!res.writableFinished)responseAborts++;});
        // Keep every exchange below its own bound while crossing the action deadline.
        if(scenario==='custom-deadline-body'){res.writeHead(200);res.flushHeaders();}
        const timer=setTimeout(()=>{fixtureTimers.delete(timer);if(!res.destroyed)res.end(JSON.stringify({data:result}));},responseDelay);
        fixtureTimers.add(timer);
      }else res.end(JSON.stringify({data:result}));
    }catch(error){if(error instanceof IdenticalReplay){const route=req.method+' '+req.url;replays[route]=(replays[route]??0)+1;res.writeHead(409).end(JSON.stringify({error:'fixture replay refused'}));return;}refusals[route]=(refusals[route]??0)+1;errors.push('provider authorization or schema failure');res.writeHead(400).end(JSON.stringify({error:'fixture refusal'}));}
  };
  provider=createServer(tls,providerHandler);
  provider.listen(0,'127.0.0.1');await once(provider,'listening');
  const providerOrigin=`https://127.0.0.1:${provider.address().port}`;
  if (impaired === 'browser-inference') upstreamPort = provider.address().port;
  const connectInference = impaired === 'browser-inference' ? `https://127.0.0.1:${linkPort}/inference` : providerOrigin + '/inference';
  let alternateOrigin=null;
  // --credit: the stand-in credit service on its own loopback origin, called cross-origin by the
  // page only, as the credit service is.
  let creditOrigin=null;
  if (credit) {
    creditHandler = async (req, res) => {
      const route = `${req.method} ${req.url}`;
      try {
        if (!pageCaller(req.headers.origin)) {
          console.log(`Fixture credit request refused: ${route} without the page origin`);
          res.writeHead(403).end();return;
        }
        res.setHeader('Access-Control-Allow-Origin', req.headers.origin);res.setHeader('Vary', 'Origin');
        if (req.method === 'OPTIONS') {
          res.setHeader('Access-Control-Allow-Methods', 'GET,POST,DELETE');
          res.setHeader('Access-Control-Allow-Headers', 'authorization,content-type,x-credit-id');
          res.writeHead(204).end();return;
        }
        check(!req.headers.cookie, 'credit cookies omitted');
        // Only the credit routes; the credit scenarios' provider routes stay unmounted here.
        if (req.url.startsWith('/api/') || !await credit.handler(req, res, '/credit' + req.url)) {
          res.writeHead(404).end();return;
        }
        const path = req.url.split('?')[0];
        if (path === '/accounts/create') console.log('Fixture credit account created');
        else if (path === '/topup/create/btc-lightning') {
          const invoice = credit.state.invoices.at(-1);
          console.log(`Fixture credit invoice ${invoice.invoice_id}: ${invoice.amount} sats, payable until ${new Date(invoice.expires_at * 1000).toISOString()}`);
        } else if (req.method === 'POST' && path === '/keys') {
          const key = credit.state.keys.at(-1);
          console.log(`Fixture credit key ${key._id} minted: ${key.usage_limit_usd} USD, ${key.reset_period ? key.reset_period + ' reset' : 'expires ' + key.expire_at}`);
        } else if (req.method === 'DELETE') console.log(`Fixture credit key ${path.slice('/keys/'.length)} deleted (HTTP ${res.statusCode})`);
      } catch {
        console.log(`Fixture credit request refused: ${route}`);
        if (!res.headersSent) res.writeHead(400, {'Content-Type':'application/json'}).end(JSON.stringify({error:'fixture credit refusal'}));
        else res.destroy();
      }
    };
    creditServer = createServer(tls, creditHandler);
    creditServer.listen(0, '127.0.0.1');await once(creditServer, 'listening');
    creditOrigin = `https://127.0.0.1:${creditServer.address().port}`;
  }
  const advertisedCredit = creditOrigin && (publicProviderOrigin ?? creditOrigin);
  if(originCase){alternateProvider=createServer(tls,providerHandler);alternateProvider.listen(0,'127.0.0.1');await once(alternateProvider,'listening');alternateOrigin=`https://127.0.0.1:${alternateProvider.address().port}`;}
  const injection=`\nimport * as fixtureApi from './pkg/tau_web.js';\nconst fixtureSink=(kind,values)=>postMessage({fixture_sink:{kind,values:values.map(value=>{let json;try{json=JSON.stringify(value);}catch{}return {text:String(value),json};})}});for(const kind of ['log','info','warn','error','debug']){const originalConsole=console[kind].bind(console);console[kind]=(...values)=>{fixtureSink(kind,values);originalConsole(...values);};}self.addEventListener('error',event=>fixtureSink('error',[event.message]));self.addEventListener('unhandledrejection',event=>fixtureSink('rejection',[event.reason]));\n\nconst fixtureSend=self.postMessage.bind(self);self.postMessage=(value,...transfer)=>{if(value?.runtime_retired===true)fixtureSend({fixture_provider_custody:fixtureApi.provider_key_is_set(),fixture_provider_custody_point:'ending_worker'});return fixtureSend(value,...transfer);};const fixtureHolds=new Map();const transportFetch=self.fetch.bind(self);let dispatchControl=null,rollbackClock=false;const fixtureDateNow=Date.now.bind(Date);const observedFetch=(input,init)=>{const request=input instanceof Request?input:new Request(input,init);const url=new URL(request.url);if(url.hostname!=='127.0.0.1'&&url.origin!==${JSON.stringify(publicProviderOrigin)})throw Error('fixture request origin refused');postMessage({fixture_dispatch:{method:request.method,path:url.pathname+url.search,origin:url.origin}});return transportFetch(input,init).then(response=>{if(rollbackClock&&url.pathname==='/api/v1/vm'&&request.method==='GET'){rollbackClock=false;Date.now=()=>fixtureDateNow()-10000;postMessage({fixture_clock_rollback:true});}return response;});};self.fetch=async(input,init)=>{const request=input instanceof Request?input:new Request(input,init);if(dispatchControl&&request.url.includes('/renew?')){const repeat=request.clone(),control=dispatchControl;dispatchControl=null;const response=await observedFetch(input,init);if(control.authorization)repeat.headers.set('Authorization',control.authorization);await observedFetch(repeat);return response;}return observedFetch(input,init);};const original=onmessage;onmessage=async e=>{const f=e.data?.request?.fixture;if(!f){await original(e);if(e.data?.request?.task||e.data?.request?.goal_accept||e.data?.request?.requirements_answer)postMessage({fixture_task_complete:true});if(e.data?.request?.lifecycle)postMessage({fixture_lifecycle:e.data.request.lifecycle});return;}if(f.rollbackClock)rollbackClock=true;if(f.restoreClock)Date.now=fixtureDateNow;if(f.providerCustody)postMessage({fixture_provider_custody:fixtureApi.provider_key_is_set(),fixture_provider_custody_point:f.providerCustody});if(f.dispatchControl)dispatchControl=f.dispatchControl;if(f.hold){let release;const p=new Promise(r=>release=r);fixtureHolds.set(f.hold,release);fixtureApi.test_hold_session_point(f.hold,p,()=>postMessage({fixture_point:f.hold}));}if(f.release)fixtureHolds.get(f.release)?.();if(f.fail)await fixtureApi.test_seed_backup_fail_append();if(f.command)postMessage({fixture_command:JSON.parse(await fixtureApi.run_command(JSON.stringify({machine:'machine-a',command:'true'})))});if(f.journalNeedles){let contains=false,available=true;for(const needle of f.journalNeedles){const result=JSON.parse(await fixtureApi.test_poc_journal(needle));available &&=typeof result.contains==='boolean'&&Number.isSafeInteger(result.records)&&result.records>0;contains ||=result.contains===true;}postMessage({fixture_journal_batch:{contains,available,checked:f.journalNeedles.length}});}if(f.journal){const result=JSON.parse(await fixtureApi.test_poc_journal(f.journal));postMessage({fixture_journal:result});}if(f.probe)postMessage({fixture_probe:JSON.parse(await fixtureApi.test_poc_protect_output(JSON.stringify(f.probe)))});postMessage({fixture_ack:true});};\n`;
  const readinessInjection=`
if (${readinessCase}) {
 const fixtureSetTimeout=self.setTimeout.bind(self), fixtureClearTimeout=self.clearTimeout.bind(self);
 const fixtureRealPerformance=performance.now.bind(performance);let fixtureMonoOffset=0;Object.defineProperty(performance,'now',{value:()=>fixtureRealPerformance()+fixtureMonoOffset});
 const fixtureReadyTimers=new Map(); let fixtureReadySerial=1000000000;
 self.setTimeout=(callback,delay,...args)=>{if(callback.toString().includes('readyPurchase()')){const id=++fixtureReadySerial;fixtureReadyTimers.set(id,{callback,delay});return id;}return fixtureSetTimeout(callback,delay,...args);};
 self.clearTimeout=id=>{if(!fixtureReadyTimers.delete(id))fixtureClearTimeout(id);};
 ${readinessClock===null?'':`Date.now=()=>${readinessClock};`}
 const previousReadyMessage=onmessage;
 onmessage=async event=>{const f=event.data?.request?.fixture;
  if(f?.clearProvider){fixtureApi.test_provider_clear();await reportStore(await fixtureApi.open());postMessage({fixture_provider_cleared:true});return;}
  if(f?.readinessClock!==undefined){const now=f.readinessClock;fixtureMonoOffset+=Math.max(0,now-Date.now());Date.now=()=>now;postMessage({fixture_ready_clock:now});return;}
  if(f?.readinessTick){if(fixtureReadyTimers.size!==1)throw Error('expected exactly one readiness timer');const [id,timer]=fixtureReadyTimers.entries().next().value;fixtureReadyTimers.delete(id);await timer.callback();postMessage({fixture_ready_tick:timer.delay});return;}
  return previousReadyMessage(event);
 };
}
`;
  // The test build's runtime credit-origin hook (tracer builds only) points the page at the stand-in.
  const advertisedProvider = publicProviderOrigin ?? providerOrigin;
  const creditHook = advertisedCredit ? `\nfixtureApi.test_credit_origin(${JSON.stringify(advertisedCredit)}, ${JSON.stringify(advertisedProvider)});\n` : '';
  const fixtureSettings = {provider_origin:advertisedProvider+'/',relay_url:publicRelayUrl ?? fixtureInfo.relay,
    chat_endpoint:impaired === 'browser-inference' ? connectInference : advertisedProvider+'/inference',model:'fixture-a',topup_sat:1200};
  const paymentControl = `<button id="fixture-pay" type="button">Mark synthetic invoice paid</button>
    <output id="fixture-pay-status"></output><script type="module" src="/fixture-payment.js"></script>`
    + (credit ? `<button id="fixture-credit-pay" type="button">Mark synthetic credit invoice paid</button>
    <output id="fixture-credit-pay-status"></output><script type="module" src="/fixture-credit-payment.js"></script>` : '');
  page=createServer(tls,async(req,res)=>{
    try{
      if (liveWww || upgradeFrom) res.setHeader('Cache-Control', 'no-store');
      if (localJourney && serveLocalLink(req, res)) return;
      if (localJourney && req.method === 'POST' && req.url === '/fixture-payment') {
        if (!pageCaller(req.headers.origin) || payments.length !== 1 || paid) {res.writeHead(409).end();return;}
        markPaid();
        res.writeHead(204).end();return;
      }
      // --credit: settle the newest unpaid, unexpired credit invoice, separately from the machine
      // invoice. The same access rule as the model script control.
      if (credit && req.method === 'POST' && req.url === '/fixture-credit-payment') {
        const answer = (status, value) => res.writeHead(status, {'Content-Type':'application/json'}).end(JSON.stringify(value));
        if (!pageCaller(req.headers.origin)) {answer(403, {error:'the page origin is required'});return;}
        const invoice = credit.settle(CREDIT_USD_PER_SAT);
        if (!invoice) {
          console.log('Fixture credit settlement refused: no unpaid, unexpired credit invoice');
          answer(409, {error:'no unpaid, unexpired credit invoice'});return;
        }
        console.log(`Fixture credit invoice ${invoice.invoice_id} settled: ${invoice.amount} sats; balance ${credit.state.balance} USD`);
        answer(200, {invoice_id:invoice.invoice_id, amount_sat:invoice.amount, balance_usd:credit.state.balance});return;
      }
      if (credit && req.method === 'GET' && req.url === '/fixture-credit-payment.js') {
        res.setHeader('Content-Type','text/javascript');
        res.end(`document.querySelector('#fixture-credit-pay').addEventListener('click', async event => {
          const button = event.currentTarget;
          button.disabled = true;
          const response = await fetch('/fixture-credit-payment', {method:'POST',redirect:'error'});
          const value = await response.json().catch(() => ({}));
          document.querySelector('#fixture-credit-pay-status').textContent = response.ok
            ? 'Synthetic credit payment recorded for ' + value.invoice_id : 'An unpaid synthetic credit invoice is required';
          button.disabled = false;
        });`);return;
      }
      // The same access rule as the payment control: this loopback listener, its pinned
      // certificate and the page's own Origin.
      if (serving && req.method === 'POST' && req.url === '/fixture-model-script') {
        const answer = (status, value) => res.writeHead(status, {'Content-Type':'application/json'}).end(JSON.stringify(value));
        const refuse = reason => {console.log(`Fixture model script refused: ${reason}`);answer(400, {error:reason});};
        if (req.headers.origin !== pageOrigin) {answer(403, {error:'the page origin is required'});return;}
        if (!/^application\/json(;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '')) {
          answer(415, {error:'the script is application/json'});return;
        }
        // Keep only the bound; read a little past it so the refusal is delivered, not reset.
        const chunks = [];let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 16 * MODEL_SCRIPT_BYTES) {req.destroy();return;}
          if (size <= MODEL_SCRIPT_BYTES) chunks.push(chunk);
        }
        if (size > MODEL_SCRIPT_BYTES) {refuse(`script larger than ${MODEL_SCRIPT_BYTES} bytes`);return;}
        let replies;
        try {
          replies = parseModelScript(Buffer.concat(chunks));
        } catch (error) {
          if (!(error instanceof ModelScriptError)) throw error;
          refuse(error.message);return;
        }
        const {allowed, fits} = await control({model_commands:replies.filter(reply => reply.tool === 'exec').map(reply => reply.command)});
        const long = fits.findIndex(ok => !ok);
        if (long >= 0) {refuse(`exec reply ${long + 1} is longer than the page can launch on the machine`);return;}
        // Without a machine, commands reach the fixture's restricted sshd on this computer. Admit
        // only the commands it already runs, by its own whole-wrapper comparison.
        const refused = machineSsh ? -1 : allowed.findIndex(ok => !ok);
        if (refused >= 0) {
          refuse(`exec reply ${refused + 1} is not a command the fixture's restricted SSH server runs; use --machine-ssh for other commands`);
          return;
        }
        modelScript = {replies, next:0};
        console.log(`Fixture model script set: ${replies.length} replies (${replies.map(reply => reply.tool).join(', ')})`);
        answer(200, {accepted:replies.length});return;
      }
      // The conversation's script: the same access rule as the model script control.
      if (serving && req.method === 'POST' && req.url === '/fixture-conversation-script') {
        const answer = (status, value) => res.writeHead(status, {'Content-Type':'application/json'}).end(JSON.stringify(value));
        if (req.headers.origin !== pageOrigin) {answer(403, {error:'the page origin is required'});return;}
        if (!/^application\/json(;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? '')) {
          answer(415, {error:'the script is application/json'});return;
        }
        const chunks = [];let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 16 * CONVERSATION_SCRIPT_BYTES) {req.destroy();return;}
          if (size <= CONVERSATION_SCRIPT_BYTES) chunks.push(chunk);
        }
        try {
          const replies = parseConversationScript(size > CONVERSATION_SCRIPT_BYTES ? Buffer.alloc(CONVERSATION_SCRIPT_BYTES + 1) : Buffer.concat(chunks));
          conversationScript = {replies, next: 0};
          console.log(`Fixture conversation script set: ${replies.length} replies`);
          answer(200, {accepted: replies.length});
        } catch (error) {
          if (!(error instanceof ConversationScriptError)) throw error;
          console.log(`Fixture conversation script refused: ${error.message}`);
          answer(400, {error: error.message});
        }
        return;
      }
      if (localJourney && req.method === 'GET' && req.url === '/fixture-payment.js') {
        res.setHeader('Content-Type','text/javascript');
        res.end(`document.querySelector('#fixture-pay').addEventListener('click', async event => {
          const button = event.currentTarget;
          button.disabled = true;
          const response = await fetch('/fixture-payment', {method:'POST',redirect:'error'});
          document.querySelector('#fixture-pay-status').textContent = response.ok
            ? 'Synthetic payment recorded' : 'A pending synthetic invoice is required';
          button.disabled = response.ok;
        });`);return;
      }
      if(req.url==='/poc-defaults.json') {
        defaultsReads++;
        if(scenario==='account-no-defaults'){res.writeHead(404).end();return;}
        res.setHeader('Content-Type','application/json');res.end(JSON.stringify({...fixtureSettings,...(useDeploymentRelay?{relay_key:deploymentRelay}:{})}));return;
      }
      if(req.url==='/credential-trap'){errors.push('redirect reached credential trap');res.writeHead(400).end();return;}
      const requested = new URL(req.url, 'https://fixture.invalid').pathname;
      if (requested.startsWith('/voice/')) {
        // Voice assets come only from the placed `dist/voice` tree, and only the files its
        // manifest lists. Every request is logged, so a check can count what was fetched.
        const asset = await voiceAsset(requested.slice('/voice/'.length));
        console.log(`Fixture voice request GET ${requested} ${asset ? 200 : 404}`);
        if (!asset) {res.writeHead(404).end();return;}
        res.setHeader('Content-Type', asset.type);res.setHeader('Cache-Control', 'no-store');res.end(asset.data);return;
      }
      if (requested.startsWith('/speech/')) console.log(`Fixture voice request GET ${requested}`);
      let file, data, contentType;
      if (liveWww) {
        const asset = await readLiveAsset(req.url);
        if (!asset) {res.writeHead(404).end();return;}
        ({file, data, contentType} = asset);
        res.setHeader('Content-Security-Policy', pagePolicy);
      } else {
        const path = new URL(req.url, 'https://fixture.invalid').pathname;
        file = path === '/' ? 'index.html' : path.slice(1);
        contentType = fixtureAssetType(file);
        if (!contentType) {res.writeHead(404).end();return;}
        data = await readFile(join(upgradeFrom && !upgraded ? upgradeFrom : 'dist/tracer', file));
      }
      if(file==='index.html'){
        check(data.toString().includes(requiredCsp),'served CSP unchanged');
        if (localJourney) data = banner(data.toString(), paymentControl);
      }
      if (file === 'worker.js') {
        res.setHeader('Content-Security-Policy', pagePolicy);
        data = data.toString() + injection + readinessInjection + creditHook +
          (readinessClock === null ? '' : `\nDate.now=()=>${readinessClock};\n`);
        if (publicProviderOrigin || publicRelayUrl) {
          data = data.replace('  identify_execution(incarnation);',
            `  fixtureApi.test_public_fixture_endpoints(${JSON.stringify(publicProviderOrigin)}, ${JSON.stringify(publicRelayUrl)});\n  identify_execution(incarnation);`);
        }
      }
      res.setHeader('Set-Cookie','fixture_cookie=must_be_omitted; Secure; SameSite=None');
      res.setHeader('Content-Type',contentType);res.end(data);
    }catch{res.writeHead(500).end('fixture file refused');}
  });
  page.listen(0,'127.0.0.1');await once(page,'listening');
  const pageOrigin=`https://127.0.0.1:${page.address().port}`;
  if (localJourney) console.log('Fixture listeners '+JSON.stringify({...fixtureAddresses(fixtureInfo,pageOrigin,providerOrigin),...(creditOrigin?{credit:creditOrigin}:{})}));
  if (serving) {
    console.log('Fixture settings '+JSON.stringify({...fixtureSettings,relay_key:'synthetic deployment identity'}));
    const {no_build: _, live_www: __, ...options} = serveOptions;
    console.log('Serve options '+JSON.stringify({...options, ...(liveWww ? {live_www: true} : {}),
      machine_host_key:machineSsh?`${serveOptions.machine_host_key} (${hostPin})`:null,
      machine_user:machineSsh?serveOptions.machine_user:null}));
    console.log(machineSsh
      ? `Commands run on the machine at ${machineSsh}, through the local relay. The fixture's own SSH server is closed.`
      : 'Commands run on this computer, in the fixture\'s restricted SSH server and its temporary machine directory.');
    console.log(`Model script control POST ${pageOrigin}/fixture-model-script; the fixed replies answer until a script is set`);
    if (credit) {
      console.log(`Credit stand-in ${advertisedCredit}; the page's credit origin is set to it. Model requests with a key it mints go to the stand-in model at ${fixtureSettings.chat_endpoint}`);
      console.log(`Credit settlement control POST ${pageOrigin}/fixture-credit-payment, or the page's "Mark synthetic credit invoice paid" button; it settles the newest unpaid credit invoice at ${CREDIT_USD_PER_SAT} USD per sat`);
    }
    if (serveCustomOffer) {
      console.log(`Custom offer: ${publicCustom.id} (${publicCustom.name}, ${publicRegion.name}, per month), priced in EUR cents; first-period quote at ${EUR_CENT_MSAT} millisats per EUR cent, no tax or fee, ${PUBLIC_PERIOD_SECONDS} seconds. Offer ${publicCustomHourly.id} is hourly, which the page refuses`);
    }
    if (extraPageOrigin) console.log(`The fake provider also answers the page origin ${extraPageOrigin}`);
    console.log(`Synthetic inference key ${inference}`);
    console.log(`Local certificate public-key pins ${spki},${fixtureInfo.spki}`);
    await new Promise(resolve=>{
      const stop = () => {process.off('SIGINT',stop);process.off('SIGTERM',stop);resolve();};
      process.once('SIGINT',stop);
      process.once('SIGTERM',stop);
    });
    const status = await control({inspect:true});
    console.log('Fixture SSH server on this computer '+JSON.stringify({connections:status.ssh_connections,
      commands:status.execs.length,relay_dials:status.dials,model_requests:count('POST /inference')}));
    if (credit) {
      const state = credit.state;
      console.log('Fixture credit on this computer '+JSON.stringify({accounts:state.accountCalls,invoices:state.invoices.length,
        settled:state.invoices.filter(invoice => credit.isSettled(invoice.invoice_id)).length,
        balance_usd:state.balance,keys_minted:state.keys.length,keys_deleted:state.keys.filter(key => key.deleted_at).length,
        model_requests:creditModelRequests}));
    }
    break qualification;
  }
  browser=spawn(process.env.CHROME,['--headless','--no-sandbox','--disable-gpu','--disable-background-networking','--disable-component-update','--disable-sync','--disable-default-apps','--no-first-run','--remote-debugging-port=0','--ignore-certificate-errors-spki-list='+spki+','+fixtureInfo.spki,...(localJourney?localBrowserFlags(page.address().port):[]),'--user-data-dir='+join(temp,'profile'),'about:blank'],{stdio:['ignore','ignore','pipe'],...(localJourney ? localBrowserDirectory(temp) : {})});
  const endpoint=await new Promise((resolve,reject)=>{let output='';browser.stderr.on('data',chunk=>{output=(output+chunk).slice(-8192);const m=output.match(/DevTools listening on (ws:\/\/\S+)/);if(m)resolve(m[1]);});browser.once('exit',code=>reject(Error(`fixture browser exited (${code}): ${output.trim()}`)));});
  if (localJourney) console.log('Browser control listener '+new URL(endpoint).origin);
  socket=new WebSocket(endpoint);await once(socket,'open');let sequence=0;const calls=new Map();
  socket.addEventListener('message',e=>{const message=JSON.parse(e.data),p=calls.get(message.id);if(p){calls.delete(message.id);message.error?p.reject(Error('browser command failed')):p.resolve(message.result);}});
  socket.addEventListener('close',()=>{for(const pending of calls.values())pending.reject(Error('fixture browser connection closed'));calls.clear();});
  const call=(method,params={},sessionId)=>new Promise((resolve,reject)=>{const id=++sequence;calls.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})}));});
  const {targetId}=await call('Target.createTarget',{url:'about:blank'}),{sessionId}=await call('Target.attachToTarget',{targetId,flatten:true});
  await call('Page.enable',{},sessionId);
  if(layoutProof || customSizes || refusedInvoice)await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true},sessionId);
  await call('Page.addScriptToEvaluateOnNewDocument',{source:`window.reports=[];window.events=[];window.workers=[];window.outputs=[];window.sinkLogs=[];const capture=(kind,values)=>sinkLogs.push({kind,values:values.map(value=>{let json;try{json=JSON.stringify(value);}catch{}return {text:String(value),json};})});for(const kind of ['log','info','warn','error','debug']){const originalConsole=console[kind].bind(console);console[kind]=(...values)=>{capture(kind,values);originalConsole(...values);};}window.addEventListener('error',event=>capture('error',[event.message]));window.addEventListener('unhandledrejection',event=>capture('rejection',[event.reason]));const Original=Worker;window.Worker=class extends Original{constructor(...args){super(...args);workers.push(this);this.addEventListener('error',event=>capture('worker error',[event.message]));this.addEventListener('message',e=>{outputs.push(e.data);if(e.data.fixture_sink)sinkLogs.push(e.data.fixture_sink);if(e.data.store)reports.push(e.data.store);else if(Object.keys(e.data).some(k=>k.startsWith('fixture_'))){events.push(e.data);e.stopImmediatePropagation();}});}};`},sessionId);
  const evaluate=async expression=>{
    const r=await call('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true},sessionId);
    if(r.exceptionDetails){
      const details=r.exceptionDetails,exception=details.exception;
      // Only fixed diagnostic text and numeric coordinates may leave the page.
      const classes=['Error','TypeError','ReferenceError','SyntaxError','RangeError','URIError','EvalError','AggregateError','AssertionError'];
      const kind=classes.includes(exception?.className)?exception.className:'[withheld class]';
      const message=kind==='Error'&&exception?.description?.split('\n',1)[0]==='Error: fixture wait'?'fixture wait':'[withheld message]';
      const frame=details.stackTrace?.callFrames?.[0];
      const coordinate=value=>Number.isSafeInteger(value)&&value>=0&&value<10000000;
      // Awaited rejections may carry their location only in the first anonymous stack frame.
      const anonymous=exception?.description?.split('\n')[1]?.match(/^    at (?:[^()\r\n]+ \()?<anonymous>:([1-9][0-9]{0,6}):([1-9][0-9]{0,6})\)?$/);
      const location=coordinate(frame?.lineNumber)&&coordinate(frame?.columnNumber)
        ?[frame.lineNumber+1,frame.columnNumber+1]
        :anonymous?[Number(anonymous[1]),Number(anonymous[2])]:['unknown','unknown'];
      throw Error(`page evaluation failed: ${kind}: ${message}; throw line ${location[0]}, column ${location[1]} (source text withheld)`);
    }
    return r.result.value;
  };
  const invoke=(fn,...args)=>evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);
  const wait=(expression,limit=45000)=>evaluate(`new Promise((resolve,reject)=>{const started=performance.now();const poll=()=>{const result=(${expression});if(result)return resolve(result);if(performance.now()-started>${limit})return reject(Error('fixture wait'));setTimeout(poll,25);};poll();})`);
  const click=selector=>invoke(s=>document.querySelector(s).click(),selector);
  const message=data=>invoke(d=>workers.at(-1).postMessage(d),data);
  const report=()=>evaluate('reports.at(-1)');
  const sinkHistory=[];
  const snapshotSinks=()=>evaluate('JSON.stringify({dom:document.documentElement.outerHTML,inputs:[...document.querySelectorAll("input,textarea")].map(n=>n.value),reports,sinkLogs,outputs})');
  let snapshotIndex=0;
  const layout=async(value,state)=>{if(layoutProof)await purchaseSnapshot({name:scenario,call,sessionId,evaluate,check,message,wait},value,`${String(++snapshotIndex).padStart(3,'0')}-${state}`);};
  const action=async value=>{
    const request={...value};
    if(value.action==='approve'&&!Object.hasOwn(value,'selection'))request.selection=structuredClone((await report()).procurement?.selection??null);
    if(value.action==='initial_invoice'&&!Object.hasOwn(value,'billing'))request.billing=structuredClone((await report()).procurement?.billing??null);
    await sleep(1100);const n=await evaluate('reports.length');await message({provider_request:request});await wait(`reports.length>${n}`);const result=await report();await layout(result,value.action);if(['origin-entry','custom-origin-entry'].includes(scenario)&&result.procurement?.phase)check(alternateContacts===allowedAlternateContacts,'wrong origin receives no bound-Purchase traffic');return result;
  };
  const clickInitialInvoice=async()=>{await sleep(1100);const n=await evaluate('reports.length');await click('#tau-provider-invoice');await wait(`reports.length>${n}`);const value=await report();await layout(value,'invoice');return value;};
  const journalMetadata=async(expectedTargets=0)=>{
    await evaluate('events=events.filter(e=>!e.fixture_journal)');
    await message({fixture:{journal:'fixture-journal-inspection-marker'}});
    const result=await wait('events.find(e=>e.fixture_journal)?.fixture_journal');
    check(result.contains===false&&Number.isSafeInteger(result.records)&&result.records>0&&Number.isSafeInteger(result.provider_protection)&&result.provider_protection>=0&&result.provider_protection<result.records&&Number.isSafeInteger(result.machines)&&Number.isSafeInteger(result.passes)&&result.targets===expectedTargets,'authenticated journal, allocation and target count observed');
    return {records:result.records,providerProtection:result.provider_protection,machines:result.machines,passes:result.passes,targets:result.targets,providerAccounts:result.provider_account_records};
  };
  const setOrigin=value=>invoke(value=>{document.querySelector('#tau-provider-origin').value=value;},value);
  const setKey=async keyValue=>{const n=await evaluate('reports.length');await invoke(key=>{document.querySelector('#tau-provider-key').value=key;document.querySelector('#tau-provider-key-form').requestSubmit();},keyValue);await wait(`reports.length>${n}`);check(await evaluate("document.querySelector('#tau-provider-key').value===''") ,'provider password cleared before evidence');return report();};
  const collectDispatches=async()=>{dispatches.push(...await evaluate('events.filter(e=>e.fixture_dispatch).map(e=>e.fixture_dispatch)'));await evaluate('events=events.filter(e=>!e.fixture_dispatch)');};
  const restoredAccount=async()=>{
    check((await report()).provider_configuration.key_set,'Unlock restores provider custody before publication');
    if(account!==null)check((await report()).provider_configuration.account===account,'Unlock restores the same public identity');
  };
  const reload=async()=>{sinkHistory.push(await snapshotSinks());await collectDispatches();await evaluate('workers.at(-1).terminate()');await call('Page.reload',{},sessionId);await wait("reports.at(-1)?.store_state==='locked'");await invoke(()=>{document.querySelector('#tau-passphrase').value='provisioning fixture passphrase';document.querySelector('#tau-unlock').click();});await wait("reports.at(-1)?.store_state==='unlocked'");await restoredAccount();};
  await call('Page.navigate',{url:pageOrigin+'/'},sessionId);await wait("reports.at(-1)?.store_state==='none'");
  await invoke(()=>{document.querySelector('#tau-passphrase').value=document.querySelector('#tau-confirm').value='provisioning fixture passphrase';document.querySelector('#tau-create').click();});
  await wait("!document.querySelector('#tau-seed-backup-answer').disabled&&document.querySelectorAll('#tau-seed-backup-words li').length===12");
  const recoveryWords=scenario==='restored-rental'?await evaluate("[...document.querySelectorAll('#tau-seed-backup-words li')].map(word=>word.textContent).join(' ')"):null;
  await click('#tau-seed-backup-answer');await wait("!document.querySelector('#tau-seed-backup-skip').disabled");await click('#tau-seed-backup-skip');
  await wait(localJourney ? "!document.querySelector('#tau-provider-catalogue').disabled" : "!document.querySelector('#tau-provider-key-form button').disabled");
  const beforeAccountEntry=await journalMetadata();
  check(await evaluate("!document.querySelector('#tau-provider-existing').open && document.querySelector('#tau-provider-existing').contains(document.querySelector('#tau-provider-key-form'))"),'existing-account fold starts closed and retains its form');
  if (localJourney) {
    check(await evaluate("document.querySelector('#tau-provider-existing').inert && document.querySelector('#tau-provider-existing').hidden"), 'obsolete entry controls are inactive');
    check(beforeAccountEntry.providerAccounts===0 && defaultsReads===1 && !account && !Object.keys(counts).length, 'settings loaded into a fresh store before the first provider action');
  } else {
  check(await evaluate("document.querySelector('#tau-step-machine-action #tau-provider-catalogue')!==null"),'first provider action generates without promoting paste');
  const foldSends=await invoke(async()=>{
    const current=workers.at(-1),send=current.sendAt;let sends=0;
    current.sendAt=(...args)=>{sends++;return send(...args);};
    try {
      const summary=document.querySelector('#tau-provider-existing > summary');
      summary.click();await new Promise(resolve=>setTimeout(resolve,50));
      summary.click();await new Promise(resolve=>setTimeout(resolve,50));
      return sends;
    } finally {current.sendAt=send;}
  });
  check(foldSends===0,'existing-account disclosure sends no action or approval');
  assert.deepEqual(await journalMetadata(),beforeAccountEntry,'disclosure changes no custody or allocation');
  }
  if(scenario==='account-no-defaults') {
    const before=Object.values(counts).reduce((a,b)=>a+b,0);
    const refused=await action({action:'catalogue'});
    check(refused.store_error?.includes('valid deployment defaults')&&!refused.provider_configuration.key_set,'generation without deployment defaults refused');
    check(Object.values(counts).reduce((a,b)=>a+b,0)===before,'missing defaults sends no provider request');
    assert.deepEqual(await journalMetadata(),beforeAccountEntry,'missing defaults creates no custody');
    await setOrigin(providerOrigin);check(!(await setKey(secret)).store_error,'existing-account fallback works without defaults');account=publicIdentity(secret);
  } else if(enteredAccount) {
    if(scenario==='origin-validation') {
      for(const origin of ['', 'http://127.0.0.1', 'https://@127.0.0.1', providerOrigin+'?', providerOrigin+'#', providerOrigin+'/..', providerOrigin+'/%2e', providerOrigin+'\\', ' '+providerOrigin, 'https://[::1', 'https://127.0.0.1:65536']) {
        await setOrigin(origin);const refused=await setKey(other);
        check(refused.store_error&&!refused.provider_configuration.recorded&&!refused.provider_configuration.key_set,'invalid first entry installs no account');
        assert.deepEqual(await journalMetadata(),beforeAccountEntry,'invalid first origin appends nothing');
      }
      check(Object.keys(counts).length===0,'invalid first origins dispatch no provider traffic');
    }
    await setOrigin(providerOrigin+'/');
    check(!(await setKey(secret)).store_error,'provider key admitted into encrypted custody');
    account=publicIdentity(secret);
  }
  if(enteredAccount||scenario==='account-no-defaults') {
    const after=await journalMetadata();check(after.records===beforeAccountEntry.records+1,'entry appends exactly one custody record');
    check((await report()).provider_configuration.origin===providerOrigin,'entered origin normalized by worker');
  }
  if(layoutProof){
    await invoke((url,key)=>{document.querySelector('#tau-poc-endpoint').value=url;document.querySelector('#tau-poc-model').value='fixture-a';document.querySelector('#tau-poc-key').value=key;document.querySelector('#tau-poc-inference-form').requestSubmit();},providerOrigin+'/inference',inference);
    await wait('reports.at(-1)?.poc_configuration?.key_set');
  }
  let current;
  if (localJourney) {
    const before = await evaluate('reports.length');
    await click('#tau-provider-catalogue');
    await wait(`reports.length>${before}`);
    current = await report();
    check(current.provider_configuration.account === account && current.provider_configuration.origin === providerOrigin, 'first provider action records the settings-bound identity');
    assert.equal((await journalMetadata()).providerAccounts, 1, 'exactly one durable generated provider account');
  } else current=await action({action:'catalogue'});
  if (customSizes) {
    const GiB = 1024 ** 3;
    selectedResources = {pricing_id: 2, cpu: 2, memory: 4 * GiB, disk: 20 * GiB, disk_type: 'ssd',
      disk_interface: 'pcie', ip4_count: 1, ip6_count: 1, network_mbps: 1000};
    await click('#m2-new');
    await wait("document.body.dataset.screen==='rent-server' && document.querySelector('#m4-offer-cards button:nth-child(4):enabled')?.checkVisibility()");
    const {root: {nodeId: rootId}} = await call('DOM.getDocument', {}, sessionId);
    for (const [index, title] of [[1, /Small fixed fixture.*RAM.*disk/], [2, /Small.*RAM.*disk.*Price in the next step/]]) {
      const {nodeId} = await call('DOM.querySelector', {nodeId: rootId, selector: `#m4-offer-cards button:nth-child(${index})`}, sessionId);
      const {nodes: [button]} = await call('Accessibility.getPartialAXTree', {nodeId}, sessionId);
      assert.equal(button.role.value, 'button');
      assert.match(button.name.value, title);
    }
    await evaluate("document.querySelector('#m4-offer-cards button').focus()");
    for (const [key, code] of [['Tab', 9], ['Enter', 13]]) {
      const event = {key, code: key, windowsVirtualKeyCode: code};
      await call('Input.dispatchKeyEvent', {...event, type: 'keyDown', text: key === 'Enter' ? '\r' : ''}, sessionId);
      await call('Input.dispatchKeyEvent', {...event, type: 'keyUp'}, sessionId);
      check(await evaluate("document.activeElement.matches('#m4-offer-cards button:nth-child(2)')"), `${key} leaves focus on the first ready size`);
    }
    check(await evaluate("document.activeElement.matches('#m4-offer-cards button:nth-child(2)[aria-pressed=true]')"), 'Tab and Enter select a ready size');
    await evaluate("document.querySelector('#tau-provider-image').value='3'");
    await sleep(1100);
    await click('#tau-provider-selection-form button[type=submit]');
    await wait("document.body.dataset.screen==='rent-confirm' && reports.at(-1)?.procurement?.selection");
    assert.deepEqual((await report()).procurement.selection.resources, selectedResources);
    assert.equal(count('POST /api/v1/vm/custom-template/price'), 1, 'the ready size reaches the existing quote path once');
    assert.ok(mutationRoutes.every(route => count(route) === 0), 'review sends no order or invoice');
    console.log('PASS custom-sizes: keyboard, accessible card names and quote accepted');
    await closeBrowser(browser, () => call('Browser.close'));
    break qualification;
  }
  if(scenario==='missing-limits'){check(current.store_error&&!current.provider_catalogue,'missing limits object refuses catalogue before approval');check(!Object.values(effects).some(Boolean),'missing limits creates no provider effect');missingLimitsRefusals++;fixed.limits={};current=await action({action:'catalogue'});check(current.store_error&&!current.provider_catalogue,'missing custom limits object refuses catalogue before approval');missingLimitsRefusals++;custom.limits={};current=await action({action:'catalogue'});}if(!current.provider_catalogue)throw Error(JSON.stringify({reason:current.store_error,counts,errors}));  check(current.provider_catalogue.offers.templates.length===3,'actual catalogue fetched');
  check(await evaluate("[...document.querySelectorAll('#tau-provider-offer option')].some(o=>o.textContent.includes('London'))"),'London selectable');
  check(await evaluate("[...document.querySelectorAll('#tau-provider-offer option')].find(o=>o.textContent.includes('Hourly')).disabled"),'hourly unsupported before approval');
  // In the upgrade, the earlier page still draws this list.
  if(!upgradeFrom)check(await evaluate("(()=>{const offers=[...document.querySelectorAll('#tau-provider-offer option')].filter(o=>o.value&&!o.disabled);return offers.length>1&&offers.findIndex(o=>o.value==='fixed:5')===offers.length-1;})()"),'an offer paid by the year comes last');
  check(await evaluate("[...document.querySelectorAll('#tau-provider-image option')].find(o=>o.value==='4').disabled"),'encrypted image unsupported before approval');
  if(layoutProof){
    const traffic=Object.values(counts).reduce((a,b)=>a+b,0);
    await invoke(()=>{const fold=document.querySelector('#tau-step-machine-fold');if(fold.open)fold.querySelector('summary').click();document.querySelector('#tau-provider-offer').value='custom:2';document.querySelector('#tau-provider-image').value='3';document.querySelector('#tau-provider-resources').value='{';document.querySelector('#tau-provider-selection-form').requestSubmit();});
    check(await evaluate("document.querySelector('#tau-provider-size-error').innerText==='Enter valid custom resource JSON.' && !document.querySelector('#tau-provider-size-error').closest('details:not([open])')"),'custom JSON failure stays visible beside Machine');
    check(Object.values(counts).reduce((a,b)=>a+b,0)===traffic,'invalid custom JSON sends no request');
    await layout(await report(),'resources-error');
    await invoke(()=>{const input=document.querySelector('#tau-provider-resources');input.closest('details').open=true;input.focus();input.setSelectionRange(1,1);});
    const reportsBefore=await evaluate('reports.length');await message({lifecycle:'hidden'});await message({lifecycle:'visible'});await wait(`reports.length>${reportsBefore}`);
    check(await evaluate("document.activeElement.id==='tau-provider-resources' && document.activeElement.selectionStart===1 && document.activeElement.value==='{'"),'ordinary reports keep the edited form and cursor');
  }
  if(['account-generated','account-entered','account-lock','relay-deployment'].includes(scenario)) {
    check(current.provider_configuration.account===account,'fixture signature public identity matches recorded account report');
    check(await evaluate("document.querySelector('#tau-provider-key-form').hidden && !document.querySelector('#tau-provider-account-fixed').hidden"),'recorded custody hides existing-account form');
    const before=await journalMetadata(),requests=Object.values(counts).reduce((a,b)=>a+b,0);
    check((await setKey(other)).store_error==='Provider account already recorded','stale entry cannot replace custody before any purchase');
    assert.deepEqual(await journalMetadata(),before,'stale entry appends nothing');
    check(Object.values(counts).reduce((a,b)=>a+b,0)===requests,'stale entry dispatches nothing');
    const beforeDefaults=defaultsReads;
    if(scenario==='account-generated')await reload();
    else {
      await click('#tau-lock');await wait("reports.at(-1)?.store_state==='locked'");
      await invoke(()=>{document.querySelector('#tau-passphrase').value='provisioning fixture passphrase';document.querySelector('#tau-unlock').click();});
      await wait("reports.at(-1)?.store_state==='unlocked'");await restoredAccount();
    }
    if(scenario==='relay-deployment') {
      check(defaultsReads===beforeDefaults,'Lock redelivers retained deployment material without another defaults fetch');
      check(await evaluate("document.querySelector('#tau-provider-relay-guidance').textContent==='Registering the machine SSH public key with the provider does not enroll the relay. The deployment relay key is in use. You still need published pins and approvals for the goal, class, access and installation declaration.'"),'deployment guidance retains SSH registration, pin and approval qualifications');
      check(await evaluate("document.querySelector('#tau-relay-task-guidance').textContent==='After enrollment, configure inference, then press Start session for the displayed model and machine. Copy its public keys. Install the SSH line. The deployment relay key is in use.'"),'task guidance retains configuration and SSH installation without manual relay enrollment');
      check((await report()).provider_configuration.relay_deployed===true,'replacement worker receives deployment relay key before Unlock');
      check(await evaluate("!document.body.textContent.includes('35'.repeat(32)) && [...document.querySelectorAll('input,textarea')].every(n=>!n.value.includes('35'.repeat(32)))"),'deployment private key never enters page inputs or text');
    }
    current=await action({action:'catalogue'});
  }
  let signatureEncodingChecks=0,signatureReloadChecks=0;
  if(scenario==='signature-encodings'){
    const nonProtectionJournal=({records,providerProtection,...allocation})=>({records:records-providerProtection,...allocation});
    const beforeSignatureProbes=nonProtectionJournal(await journalMetadata());
    const noSelection=value=>!Object.hasOwn(value,'procurement')||(value.procurement?.selection===null&&!value.procurement.phase);
    const ordinaryRefusal=value=>value.store_state==='unlocked'&&value.lifecycle_state!=='reconciling'&&value.lifecycle_state!=='ended'&&value.store_error==='Provider response refused; saved identities remain unchanged.';
    for(const mode of [0,1,2]){
      echoSignatureMode=mode;heldSignatureEcho=null;
      let refused=await action({action:'catalogue'});
      check(ordinaryRefusal(refused)&&!refused.provider_catalogue,'encoded request signature refused before catalogue publication');
      check(heldSignatureEcho?.length===(mode===0?88:128),'actual schema-valid signature representation selected');signatureEncodingChecks++;
      await reload();await restoredAccount();
      refused=await action({action:'catalogue'});
      check(ordinaryRefusal(refused)&&!refused.provider_catalogue,'prior request signature refused after worker reload');signatureReloadChecks++;
      refused=await action({action:'select',choice:{offer_id:1,image_id:3,resources:null}});
      check(ordinaryRefusal(refused)&&noSelection(refused),'encoded request signature refused before selection or approval');
      refused=await action({action:'approve',approval:{origin:(await report()).provider_configuration.origin,machine:'machine-a',relay:fixtureInfo.relay,class_answer:'no',approve_charge:true,approve_maintained_access:true}});
      check(refused.store_state==='unlocked'&&refused.store_error==='Invalid provisioning request.'&&noSelection(refused),'unsafe signature evidence cannot become an approved entry');
      assert.deepEqual(nonProtectionJournal(await journalMetadata()),beforeSignatureProbes,'signature refusals preserve every non-protection journal record and allocation');
    }
    echoSignatureMode=null;heldSignatureEcho=null;
    current=await action({action:'catalogue'});
    check(current.provider_catalogue&&!current.store_error,'fresh unmodified catalogue remains usable after reload signature refusals');
  }
  if(scenario==='lifecycle'){
    transport='delayed';const before=await evaluate('reports.length'),imagesBefore=count('GET /api/v1/image');
    await sleep(1100);await message({provider_request:{action:'catalogue'}});
    for(let attempt=0;!heldProviderResponse&&attempt<200;attempt++)await sleep(25);check(heldProviderResponse,'real provider read is pending');
    const freezing=Date.now();await invoke(()=>document.dispatchEvent(new Event('freeze')));await wait("events.some(e=>e.fixture_lifecycle==='freeze')");check(Date.now()-freezing<2000,'freeze promptly aborts the active provider request');
    heldProviderResponse();heldProviderResponse=null;await sleep(200);
    check(count('GET /api/v1/image')===imagesBefore,'freeze cancels provider continuation before another read');
    check(!await evaluate(`reports.slice(${before}).some(r=>r.provider_catalogue)`),'late provider response cannot publish after freeze');
    transport=null;await invoke(()=>document.dispatchEvent(new Event('resume')));await wait("events.some(e=>e.fixture_lifecycle==='resume')");
    check((await action({action:'catalogue'})).provider_catalogue,'explicit resumed read works after cancellation');
  }else if(scenario==='transport'||scenario==='credentials') {
    const probes=scenario==='transport'?['redirect','oversized','malformed','stall']:[secret,Buffer.from(secret).toString('hex'),Buffer.from(secret).toString('base64'),inference];
    if(scenario==='credentials') {await invoke(url=>{document.querySelector('#tau-poc-endpoint').value=url;document.querySelector('#tau-poc-model').value='fixture-a';document.querySelector('#tau-poc-key').value='fixture~inference~key~482700';document.querySelector('#tau-poc-inference-form').requestSubmit();},providerOrigin+'/inference');await wait('reports.at(-1)?.poc_configuration?.key_set');}
    for(const probe of probes){if(scenario==='transport')transport=probe;else echo=probe;const r=await action({action:'catalogue'});check(r.store_error&&!r.provider_catalogue,'unsafe or bounded response refused');}
    transport=null;echo=null;
  } else {
    const choice={offer_id:isCustom?2:1,image_id:3,resources:isCustom?resources:null};
    await sleep(1100);let submitted=await evaluate('reports.length');
    await invoke((choice,kind)=>{document.querySelector('#tau-provider-offer').value=kind+':'+choice.offer_id;document.querySelector('#tau-provider-image').value=String(choice.image_id);document.querySelector('#tau-provider-resources').value=JSON.stringify(choice.resources??{});document.querySelector('#tau-provider-selection-form').requestSubmit();},choice,isCustom?'custom':'fixed');await wait(`reports.length>${submitted}`);current=await report();check(!current.store_error&&current.procurement.selection,'selected current price');await layout(current,'review');
    const approval={origin:current.procurement.origin,machine:'machine-a',relay:fixtureInfo.relay,class_answer:'no',approve_charge:true,approve_maintained_access:true};
    const approvalWait = invoiceExpiryDisplay ? await invoke(() => {
      const warning = document.querySelector('#tau-provider-approval-unpaid');
      return {text:warning.textContent, visible:warning.checkVisibility()};
    }) : null;
    if(originCase){
      check(await invoke(origin=>document.querySelector('#tau-provider-selection-view').textContent.includes(origin),providerOrigin),'plan review names normalized origin');
      if(scenario==='origin-validation'){
        const before=await journalMetadata(),selection=structuredClone(current.procurement.selection),requests=Object.values(counts).reduce((a,b)=>a+b,0);
        const invalid=['','http://127.0.0.1','https://','https://@127.0.0.1','https://'+secret+'@127.0.0.1',providerOrigin+'?',providerOrigin+'#',providerOrigin+'/..',providerOrigin+'/%2e',providerOrigin+'\\',' '+providerOrigin,providerOrigin+'\t/', 'https://[::1','https://127.0.0.1:65536'];
        for(const value of invalid){
          await setOrigin(value);const refused=await setKey(other);
          check(refused.store_error&&refused.procurement.origin===providerOrigin,'invalid origin preserves configured authority');
          assert.deepEqual(refused.procurement.selection,selection,'invalid configuration preserves reviewed selection');
          assert.deepEqual(await journalMetadata(),before,'invalid origin changes neither journal nor allocation');originChecks++;
        }
        const alias='a'.repeat(42)+'c',candidate=Buffer.from(alias,'base64').toString('hex');
        await setOrigin('https://'+alias.toUpperCase()+'.invalid');const refused=await setKey(candidate);
        check(refused.store_error==='Provider account already recorded'&&refused.procurement.origin===providerOrigin,'custody refuses candidate material even from a stale form');
        assert.deepEqual(await journalMetadata(),before,'normalized-key refusal preserves journal and allocation');originChecks++;
        check(Object.values(counts).reduce((a,b)=>a+b,0)===requests&&alternateContacts===0,'invalid origins dispatch nothing');
        check(await invoke(()=>document.querySelector('#tau-provider-origin').value===reports.at(-1).procurement.origin),'raw rejected entry cleared');
      }
      if(scenario==='origin-stale-review'){
        const stale=structuredClone(approval),selection=structuredClone(current.procurement.selection);
        await setOrigin(alternateOrigin);check((await setKey(secret)).store_error==='Provider account already recorded','recorded origin cannot be replaced');
        assert.deepEqual((await report()).procurement.selection,selection,'refused origin change preserves review');
        stale.origin=alternateOrigin;
        current=await action({action:'select',choice});assert.deepEqual(current.procurement.selection,selection,'fixed-origin review retains identical terms');
        const before=await journalMetadata(),requests=Object.values(counts).reduce((a,b)=>a+b,0);
        current=await action({action:'approve',approval:stale,selection});
        check(current.store_error?.includes('origin is stale')&&!current.procurement.phase,'stale origin consent refused at worker boundary');
        check(Object.values(counts).reduce((a,b)=>a+b,0)===requests,'stale consent dispatches nothing');assert.deepEqual(await journalMetadata(),before);
        await setOrigin(providerOrigin);await restoredAccount();current=await action({action:'select',choice});
        allowedAlternateContacts=alternateContacts;check(allowedAlternateContacts===0,'fixed custody and stale consent never contact the second provider');originChecks++;
      }
    }
    if(scenario==='approval-authority'){
      const setInference=async key=>{const n=await evaluate('reports.length');await invoke((url,key)=>{document.querySelector('#tau-poc-endpoint').value=url;document.querySelector('#tau-poc-model').value='fixture-a';document.querySelector('#tau-poc-key').value=key;document.querySelector('#tau-poc-inference-form').requestSubmit();},providerOrigin+'/inference',key);await wait(`reports.length>${n}&&reports.at(-1)?.poc_configuration?.key_set`);};
      const retained='retained-inference-key-9751';await setInference(retained);await setInference(inference);
      const before=await journalMetadata(),approvedSelection=structuredClone((await report()).procurement.selection);let refusalsChecked=0;
      // 4b2bd48 made output protection exact-copy only (docs/output-protection.md): encoded forms of a
      // held key pass, and a replaced (discarded) key keeps no filter. Only the exact current key is refused.
      for(const key of [inference])for(const alias of [key]){
        for(const field of ['machine','relay']){
          const candidate={...approval,[field]:field==='machine'?alias:fixtureInfo.relay+alias+'/'};
          await sleep(1100);const n=await evaluate('reports.length');await invoke(approval=>{document.querySelector('#tau-provider-machine').value=approval.machine;document.querySelector('#tau-provider-relay').value=approval.relay;document.querySelector('#tau-provider-approve-charge').checked=document.querySelector('#tau-provider-approve-access').checked=true;document.querySelector('#tau-provider-approval-form').requestSubmit();},candidate);await wait(`reports.length>${n}`).catch(async error=>{console.log(JSON.stringify({approvalDiagnostic:await evaluate("({error:reports.at(-1)?.store_error,phase:reports.at(-1)?.procurement?.phase,disabled:document.querySelector('#tau-provider-approve-charge').disabled,valid:document.querySelector('#tau-provider-approval-form').checkValidity()})"),field,aliasIndex:refusalsChecked}));throw error;});current=await report();
          check(current.store_error?.includes('protected or unscannable')&&!current.procurement.phase,'encoded inference key refused before durable approval');
          assert.deepEqual(await journalMetadata(),before,'credential refusal preserves journal and allocated identities');
          check(!machines.length&&!Object.values(effects).some(Boolean),'refused authority permits no mutation');
          await evaluate('events=events.filter(e=>!e.fixture_journal_batch)');await message({fixture:{journalNeedles:[alias]}});const inspected=await wait('events.find(e=>e.fixture_journal_batch)?.fixture_journal_batch');check(inspected.available&&inspected.checked===1&&!inspected.contains,'encoded inference absent from authenticated durable entries');
          refusalsChecked++;
        }
      }
      // The unscannable-authority refusal is retired with the scan reference (4b2bd48): no working copies can be lost.
      current=await report();
      check(current.provider_configuration?.recorded===true,'refused approval retains recorded account custody');
      // Exercise the view when protected publication withholds the public identity.
      const withheld=structuredClone(current);delete withheld.provider_configuration.account;delete withheld.provider_configuration.origin;
      await invoke(value=>workers.at(-1).onmessage({data:{store:value}}),withheld);
      check(await evaluate("document.querySelector('#tau-provider-key-status').textContent==='Provider account recorded; public identity unavailable.'&&document.querySelector('#tau-provider-key-form').hidden&&!document.querySelector('#tau-provider-account-fixed').hidden"),'unavailable public identity is accurate and cannot reopen account entry');
      await invoke(value=>workers.at(-1).onmessage({data:{store:value}}),current);
      await reload();await restoredAccount();check(!(await report()).procurement?.phase,'refusal remains unapproved after reload');assert.deepEqual(await journalMetadata(),before);
      await setInference(retained);await setInference(inference);current=await action({action:'select',choice});current=await action({action:'approve',approval});check(!current.store_error&&current.procurement.phase==='approved','safe authority remains approvable with both credential generations protected');check(!Object.values(effects).some(Boolean),'approval alone has no provider effect');
      console.log(JSON.stringify({approvalAuthorityRefusals:refusalsChecked,journalUnchanged:true,identitiesUnchanged:true}));
    }else if(scenario==='refusals'){
      changePrice=true;check((await action({action:'approve',approval})).store_error,'changed price needs renewed approval');check(!(await report()).procurement.phase,'changed charge not approved');
      check((await action({action:'select',choice:{offer_id:4,image_id:3,resources:null}})).store_error,'worker refuses hourly plan');
      check((await action({action:'select',choice:{offer_id:1,image_id:4,resources:null}})).store_error,'worker refuses encrypted image');
      check((await action({action:'select',choice:{offer_id:2,image_id:3,resources:{...resources,cpu:999}}})).store_error,'worker refuses invalid custom counts');
      check(!machines.length,'refused configuration never orders');
    }else{
      await sleep(1100);submitted=await evaluate('reports.length');await invoke(approval=>{for(const [name,value]of Object.entries({machine:approval.machine,relay:approval.relay}))document.querySelector('#tau-provider-'+name).value=value;document.querySelector('#tau-provider-approve-charge').checked=document.querySelector('#tau-provider-approve-access').checked=true;document.querySelector('#tau-provider-approval-form').requestSubmit();},approval);await wait(`reports.length>${submitted}`);current=await report();
      check(localJourney ? current.procurement.phase === 'initial_invoice' && current.procurement.billing &&
        current.store_error?.startsWith('Review the current initial Lightning quote') : !current.store_error && current.procurement.phase === 'approved',
        localJourney ? JSON.stringify({approvalError:current.store_error,phase:current.procurement.phase,counts,errors}) : 'exact configuration durably approved');
      check((await control({inspect:true})).contacts===0,'no contact before published pin');
      const identity=current.procurement.identity;
      if(originCase){
        await setOrigin(alternateOrigin);await restoredAccount();
        check((await report()).procurement.origin===providerOrigin,'entry cannot redirect approved Purchase');
        await reload();await setOrigin(alternateOrigin);await restoredAccount();
        current=await report();check(current.procurement.origin===providerOrigin,'reload and different field retain bound origin');
        assert.deepEqual(current.procurement.identity,identity);originChecks++;
      }
      const selectedAtApproval=structuredClone(current.procurement.selection);
      const publicKeys=current.procurement.public_keys;
      if(scenario==='relay-deployment')check(publicKeys.relay_pubkey===publicIdentity(deploymentRelay),'published relay public key is the deployment key used by AUTH');
      if(scenario.includes('-terms')||scenario.includes('-config')){
        changePrice=scenario.includes('-terms');changeConfig=scenario.includes('-config');
        if(scenario.endsWith('-reload')){await reload();await restoredAccount();}
        current=await action({action:'resume'});
        check(current.store_error&&current.procurement.phase==='terms_changed','changed current terms pause before create intent');
        check(!machines.length&&!(effects[createRoute]??0),'changed terms never create');
        assert.deepEqual(current.procurement.identity,identity);assert.deepEqual(current.procurement.public_keys,publicKeys);
        check((effects['POST /api/v1/ssh-key']??0)===1,'registration association retained for review');
        if(scenario==='fixed-terms'||scenario==='custom-terms'){
          current=await action({action:'approve',approval,selection:undefined});
          check(current.store_error&&current.procurement.phase==='terms_changed','missing displayed selection cannot approve changed terms');
        }
        current=await action({action:'approve',approval,selection:selectedAtApproval});
        check(current.store_error&&current.procurement.phase==='terms_changed'&&(effects[createRoute]??0)===0,'stale displayed selection cannot approve changed terms');
        assert.deepEqual(current.procurement.identity,identity);
        await reload();await restoredAccount();current=await report();
        check(current.procurement.phase==='terms_changed','pending terms survive replay without authority');
        check(!await evaluate("document.querySelector('#tau-provider-approve-charge').checked"),'renewed charge approval is explicit after reload');
        check(await evaluate("document.querySelector('#tau-provider-machine').value==='machine-a'&&document.querySelector('#tau-provider-machine').disabled"),'same machine identity displayed and locked');
        current=await action({action:'resume'});check(current.store_error&&current.procurement.phase==='terms_changed','Resume cannot approve changed terms');
        await sleep(1100);const reviewed=await evaluate('reports.length');await invoke(()=>{document.querySelector('#tau-provider-approve-charge').checked=document.querySelector('#tau-provider-approve-access').checked=true;document.querySelector('#tau-provider-approval-form').requestSubmit();});await wait(`reports.length>${reviewed}`);current=await report();check(!current.store_error&&current.procurement.phase==='registered'&&current.procurement.ssh_key_id===7,'renewed explicit page approval retains registered SSH identity');
        assert.deepEqual(current.procurement.identity,identity);assert.deepEqual(current.procurement.public_keys,publicKeys);
        await reload();await restoredAccount();
      }
      if(scenario==='custom-resource'){
        raiseMinimum=true;current=await action({action:'resume'});check(current.store_error&&!machines.length,'invalidated custom resource terms cannot create');
        await reload();await restoredAccount();selectedResources={...resources,cpu:3};
        current=await action({action:'select',choice:{offer_id:2,image_id:3,resources:selectedResources}});check(!current.store_error&&current.procurement.phase==='terms_changed','valid custom resources require renewed approval');
        current=await action({action:'approve',approval});check(!current.store_error&&current.procurement.phase==='registered'&&current.procurement.ssh_key_id===7,'same identity approves changed valid custom resources with retained SSH identity');assert.deepEqual(current.procurement.identity,identity);assert.deepEqual(current.procurement.public_keys,publicKeys);
      }
      if(['fixed-unavailable','custom-unavailable'].includes(scenario)){failCatalogue=true;current=await action({action:'resume'});check(current.store_error&&!machines.length,'unavailable selected terms send no create');assert.deepEqual(current.procurement.identity,identity);failCatalogue=false;await reload();await restoredAccount();}
      if(scenario==='failed-write'){await message({fixture:{fail:true}});await wait('events.some(e=>e.fixture_ack)');}
      if(['pre-send-reload','associated-reload'].includes(scenario)){
        const point=scenario==='pre-send-reload'?'procurement_create_intent':'procurement_associated';await message({fixture:{hold:point}});await sleep(1100);await message({provider_request:{action:'resume'}});await wait(`events.some(e=>e.fixture_point===${JSON.stringify(point)})`);await reload();check((await setKey(other)).store_error,'different account cannot resume');await restoredAccount();
      }
      if(deadlineCase){
        if(scenario==='custom-deadline-clock')await message({fixture:{rollbackClock:true}});
        responseDelay=deadlineInside?5000:11000;
        await sleep(1100);const before=await evaluate('reports.length'),started=Date.now();
        await message({provider_request:{action:'resume'}});
        // This dedicated wait covers the product's 60-second deadline, not the ordinary fixture wait.
        const deadlineReport=await evaluate(`new Promise((resolve,reject)=>{const started=performance.now();const poll=()=>{if(reports.length>${before})return resolve(reports.at(-1));if(performance.now()-started>75000)return reject(Error('deadline action did not return'));setTimeout(poll,25);};poll();})`);
        const elapsed=Date.now()-started;responseDelay=0;
        if(scenario==='custom-deadline-clock'){check(await evaluate('events.some(e=>e.fixture_clock_rollback)'),'worker wall clock rollback actually applied');await message({fixture:{restoreClock:true}});}
        console.log(JSON.stringify({deadlineObservation:{elapsedMilliseconds:elapsed,phase:deadlineReport.procurement?.phase,wallClockRollback:scenario==='custom-deadline-clock'}}));
        if(deadlineInside){
          check(elapsed<60000&&deadlineReport.procurement?.phase==='initial_invoice'&&deadlineReport.procurement?.vm_id===11,'action completes inside its remaining budget');
        }else{
          check(elapsed>=59000&&elapsed<64000,'remaining action deadline promptly cancels the pending exchange');
          for(let attempt=0;responseAborts===0&&attempt<40;attempt++)await sleep(25);
          check(responseAborts===1,'deadline abort cancels the active provider HTTP exchange');
          check(deadlineReport.store_error&&deadlineReport.procurement?.phase==='create_uncertain'&&!deadlineReport.procurement?.vm_id,'timed-out create retains uncertain intent without late success');
          check(machines.length===1&&(effects[createRoute]??0)===1&&!payments.length,'deadline cancellation preserves one possible create and no invoice');
          const savedPurchase=structuredClone(deadlineReport.procurement);
          check((await setKey(secret)).store_error==='Provider account already recorded','deadline preserves fixed custody while releasing store authority');
          await sleep(7500);
          assert.deepEqual((await report()).procurement,savedPurchase,'late headers or body cannot revive timed-out authority');
          await reload();await restoredAccount();
          assert.deepEqual((await report()).procurement,savedPurchase,'deadline uncertainty survives reload and same-account re-entry');
        }
        deadlineMeasurement={elapsedMilliseconds:elapsed,responseDelayMilliseconds:deadlineInside?5000:11000,phase:deadlineReport.procurement.phase,pending:scenario.endsWith('body')?'body':'headers',insideBudget:deadlineInside,responseAborts,wallClockRollback:scenario==='custom-deadline-clock'};
        console.log(JSON.stringify({deadlineMeasurement}));
      }
      if (!localJourney) {
        if(scenario==='fixed'){await sleep(1100);const start=await evaluate('reports.length');await invoke(()=>{workers.at(-1).postMessage({provider_request:{action:'resume'}});workers.at(-1).postMessage({provider_request:{action:'resume'}});});await wait(`reports.slice(${start}).some(r=>r.procurement?.vm_id===11&&r.procurement?.phase==='initial_invoice')`);}
        current=await action({action:'resume'});
      }
      if(lostCreate||scenario==='registration')check(/outcome.*unknown/i.test(current.store_error??''),'lost mutation diagnostic preserves unknown outcome and saved intent');
      if(transferCase&&transferPhase!=='later'){
        check(current.store_error&&current.procurement.phase==='create_uncertain'&&!current.procurement.vm_id,'unmetered offer cannot acquire an unapproved transfer cap');transferChecks++;
        const savedPurchase=structuredClone(current.procurement);
        await reload();await restoredAccount();
        for(let attempt=0;attempt<2;attempt++){
          current=await action({action:'resume'});check(current.store_error&&current.procurement.phase==='create_uncertain'&&!current.procurement.vm_id,'transfer contradiction keeps the uncertain create intent');transferChecks++;
          assert.deepEqual(current.procurement.identity,identity);assert.deepEqual(current.procurement.public_keys,publicKeys);assert.deepEqual(current.procurement.approved_selection,savedPurchase.approved_selection);
          check((effects[createRoute]??0)===1&&!(effects[invoiceRoute]??0)&&!current.poc_targets?.length,'transfer contradiction never reorders, invoices or hands off');
        }
        transferBad=false;current=await action({action:'resume'});check(current.procurement.vm_id===11&&current.procurement.phase==='initial_invoice','matching unmetered evidence recovers only the same created VM');
      }
      if(capsBad){
        check(current.store_error&&current.procurement.phase==='create_uncertain'&&!current.procurement.vm_id,(isCustom?'custom':'fixed')+' inherited caps must match before association');
        inheritedCapChecks++;const uncertain=structuredClone(current.procurement);
        await reload();await restoredAccount();
        for(let attempt=0;attempt<2;attempt++){
          current=await action({action:'resume'});check(current.store_error&&current.procurement.phase==='create_uncertain'&&!current.procurement.vm_id,'custom caps refusal preserves uncertainty on reconciliation');
          inheritedCapChecks++;assert.deepEqual(current.procurement.identity,identity);assert.deepEqual(current.procurement.public_keys,publicKeys);assert.deepEqual(current.procurement.approved_selection,uncertain.approved_selection);
          check((effects[createRoute]??0)===1&&!(effects[invoiceRoute]??0)&&!current.poc_targets?.length,'cap refusal never reorders, invoices or hands off');
        }
        check((await action({action:'approve',approval})).store_error,'cap uncertainty cannot be reset by approval');check((await action({action:'select',choice})).store_error,'cap uncertainty cannot be reset by selection');
        console.log(JSON.stringify({capRefusal:{phase:current.procurement.phase,vmId:current.procurement.vm_id??null,approvedLimits:current.procurement.approved_selection.offer.limits??{},observedLimits:returnedTemplate(machines[0].template).limits,createEffects:effects[createRoute]??0,invoiceEffects:effects[invoiceRoute]??0,checks:inheritedCapChecks}}));
        capsBad=false;current=await action({action:'resume'});check(current.procurement.vm_id===11&&current.procurement.phase==='initial_invoice','matching inherited caps recover only the same created VM');
      }
      if(cpuCase&&cpuPhase!=='later'){
        check(current.store_error&&current.procurement.phase==='create_uncertain'&&!current.procurement.vm_id,'CPU evidence refuses direct or uncertain association');
        await reload();await restoredAccount();
        for(const variant of cpuVariants){
          cpuVariant=variant;current=await action({action:'resume'});
          check(current.store_error&&current.procurement.phase==='create_uncertain'&&!current.procurement.vm_id,'CPU conflicting or missing evidence keeps the create intent');
          assert.deepEqual(current.procurement.identity,identity);
          check((effects[createRoute]??0)===1&&!current.poc_targets?.length,'CPU refusal never creates again or contacts an unpinned target');
        }
        cpuBad=false;current=await action({action:'resume'});
        check(current.procurement.vm_id===11&&current.procurement.phase==='initial_invoice','valid CPU evidence resumes the same created machine');
      }
      if(['empty-create','incomplete-create','multiple-create','conflicting-create','mismatched-image','pre-send-reload','registration','failed-write'].includes(scenario)||creationOffsetSeconds!==0){
        if(scenario!=='failed-write') {await reload();await restoredAccount();await action({action:'resume'});await action({action:'resume'});}
        if((await report()).procurement.phase==='create_uncertain'){const before=(await report()).procurement;check((await action({action:'approve',approval})).store_error,'uncertain create refuses renewed approval');assert.deepEqual((await report()).procurement.identity,before.identity);check((await report()).procurement.phase==='create_uncertain','renewal cannot erase possibly sent create');}
        check((await report()).store_error,'uncertainty paused concretely');
        check((effects[createRoute]??0)===(['pre-send-reload','registration','failed-write'].includes(scenario)?0:1),'uncertainty has no second accepted create');
        check((effects['POST /api/v1/ssh-key']??0)===(scenario==='failed-write'?0:1),'registration accepted at most once');
        check(!(await report()).poc_targets?.length,'no unpinned target');
      }else if(closeCase){
        check(current.procurement.vm_id===11&&current.procurement.phase==='initial_invoice','close starts from a confirmed associated purchase');
        const savedIdentity=structuredClone(current.procurement.identity);
        if(['close-invoice','close-intent','close-refresh-paid'].includes(scenario)){
          current=await action({action:'initial_invoice'});
          if(scenario==='close-intent')check(current.procurement.phase==='invoice_uncertain'&&!current.procurement.payment,'unreceived invoice remains an intent');
          else check(current.procurement.payment?.id===fixturePaymentId,'saved invoice retained before disappearance');
        }
        purged=true;
        if(scenario==='close-soft-deleted'){
          const before=structuredClone(current.procurement),metadata=await journalMetadata(),reads=count('GET /api/v1/vm/11/payments?limit=100&offset=0');
          payments=[{...makePayment(),is_paid:true}];
          current=await action({action:'close'});
          check(current.store_error&&count('GET /api/v1/vm/11/payments?limit=100&offset=0')===reads+1,'2xx history refuses closure of soft-deleted VM');
          assert.deepEqual(current.procurement,before);
          const after=await journalMetadata();check(after.records-metadata.records===3&&after.providerProtection-metadata.providerProtection===3,'refused close writes only three dispatched protections');
        }else if(scenario==='close-refresh-paid'){
          await message({lifecycle:'hidden'});await wait("events.some(e=>e.fixture_lifecycle==='hidden')");
          missingPayment=false;paid=true;
          const before=await journalMetadata();
          current=await action({action:'resume'});
          check(current.store_error===`The provider reports machine 11 or its payment not found. LNVPS deletes a machine left unpaid for about an hour, with its payments. Close purchase checks that the provider has no record of the machine or any payment for it and that this purchase meets the closing conditions, then closes it. These checks cannot establish whether you paid.`,'detail decoded 404 gets precise pause');
          check(current.procurement.payment.is_paid===true,'earlier paid reading remains committed');
          const after=await journalMetadata();check(after.records-before.records===3&&after.providerProtection-before.providerProtection===2,'Refresh retains Payment before missing detail');
          check(await evaluate("document.querySelector('#tau-provider-close').hidden"),'recorded paid reading hides close control');
          const traffic=Object.values(counts).reduce((a,b)=>a+b,0),journal=await journalMetadata();
          current=await action({action:'close'});check(current.store_error==='Close is only for a purchase with no recorded payment whose machine the provider no longer has.','paid local refusal');
          check(Object.values(counts).reduce((a,b)=>a+b,0)===traffic,'paid close sends nothing');assert.deepEqual(await journalMetadata(),journal);
          await reload();await restoredAccount();check((await report()).procurement.payment.is_paid===true,'paid evidence replays after decoded 404');
        }else{
          const pause='The provider reports machine 11 or its payment not found. LNVPS deletes a machine left unpaid for about an hour, with its payments. Close purchase checks that the provider has no record of the machine or any payment for it and that this purchase meets the closing conditions, then closes it. These checks cannot establish whether you paid.';
          if(scenario==='close-404-bodies'){
            const beforePurchase=structuredClone(current.procurement);
            for(const mode of ['bare','malformed','html','wrong-type','oversized']){
              missingMode=mode;
              const before=await journalMetadata();current=await action({action:'resume'});
              check(current.store_error==='Provider read refused; saved operation identities remain unchanged.','nonqualifying 404 keeps generic refusal: '+mode);
              check(!await evaluate("document.querySelector('#tau-provider-close').hidden"),'close eligibility is independent of diagnostic');
              current=await action({action:'close'});check(current.store_error&&current.procurement.phase,'nonqualifying detail 404 refuses close: '+mode);
              assert.deepEqual(current.procurement,beforePurchase);
              const after=await journalMetadata();check(after.records-before.records===3&&after.providerProtection-before.providerProtection===3,'404 refusals append protection only');
            }
            missingMode='at-bound';
          }
          current=await action({action:'resume'});check(current.store_error===pause,'own history or saved-payment decoded 404 gets precise pause');
          check(!await evaluate("document.querySelector('#tau-provider-close').hidden||document.querySelector('#tau-provider-close').disabled"),'eligible explicit close control shown');
          await reload();await setOrigin(alternateOrigin);await restoredAccount();
          const before=await journalMetadata(),beforeEffects=structuredClone(effects),beforeCounts=structuredClone(counts);
          await collectDispatches();const beforeDispatch=dispatches.length;
          await sleep(1100);const reportsBefore=await evaluate('reports.length');await click('#tau-provider-close');check(await evaluate("document.querySelector('#tau-provider-close').dataset.armed===''")&&await evaluate('reports.length')===reportsBefore,'the first Close press only asks');await click('#tau-provider-close');await wait(`reports.length>${reportsBefore}`);current=await report();await collectDispatches();
          check(!current.store_error&&!current.procurement.phase,'explicit close ends outstanding purchase');
          check(current.procurement.closed==='Closed: the provider no longer has machine 11 or any payment record for it, and this purchase recorded no payment. You can approve a new purchase.'+(scenario==='close-invoice'?` If you paid invoice ${fixturePaymentId}, the provider no longer has a record of that payment; keep your proof of payment.`:''),'retained close and invoice proof text');
          check(await evaluate("document.querySelector('#tau-provider-progress').textContent.includes('You can approve a new purchase.')&&!document.querySelector('#tau-provider-selection-form button').disabled"),'returns to offer selection');
          assert.deepEqual(effects,beforeEffects,'closing sends no provider mutation');
          const closeReads=dispatches.slice(beforeDispatch);assert.deepEqual(closeReads.map(d=>d.method+' '+d.path),['GET /api/v1/vm','GET /api/v1/vm/11','GET /api/v1/vm/11/payments?limit=100&offset=0']);
          check(closeReads.every(d=>d.origin===providerOrigin),'three signed close reads use bound origin after conflicting re-entry');
          for(const route of mutationRoutes)check(count(route)===(beforeCounts[route]??0),'close emits no raw mutation');
          const after=await journalMetadata();check(after.records-before.records===4&&after.providerProtection-before.providerProtection===3,'three protections precede exactly one durable close');
          check(after.machines===before.machines&&after.passes===before.passes,'closed allocation stays consumed');
          const closed=current.procurement.closed;await reload();await setOrigin(providerOrigin);await restoredAccount();check((await report()).procurement.closed===closed,'closure and invoice proof survive replay');
          current=await action({action:'select',choice});check(!current.store_error,'closed purchase permits offer selection');
          current=await action({action:'approve',approval});check(!current.store_error&&current.procurement.phase==='approved','new explicit approval after close');
          check(current.procurement.identity.index===savedIdentity.index+1,'new purchase never reuses closed machine allocation');
          await reload();await restoredAccount();check((await report()).procurement.phase==='approved'&&(await report()).procurement.identity.index===savedIdentity.index+1,'second purchase replays without reviving closed purchase');
        }
      }else if(existingHistory){
        check(current.procurement.vm_id===11&&current.procurement.payment?.id===fixturePaymentId,'complete initial history reuses the existing payment');
        check(current.procurement.billing?.vm_id===11,'existing history has same-VM quote evidence');
        const savedBilling=structuredClone(current.procurement.billing),quoteReads=count('GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1');
        check((effects[invoiceRoute]??0)===0,'existing paid or unpaid history never issues another invoice');
        await reload();await restoredAccount();quoteVersion=1;
        current=await action({action:'initial_invoice'});assert.deepEqual(current.procurement.billing,savedBilling);
        check(count('GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1')===quoteReads,'associated payment retains its original quote through reload');
        paid=true;current=await action({action:'resume'});
        check(current.procurement.phase==='handed_off'&&current.poc_targets[0].pin===hostPin,'existing payment continues into published-pin handoff');
        assert.deepEqual(current.procurement.identity,identity);check((effects[createRoute]??0)===1&&(effects[invoiceRoute]??0)===0,'history reuse preserves one machine and zero invoice effects');
      }else{
        if(lostCreate&&!cpuCase)current=await action({action:'resume'});
        check(current.procurement.vm_id===11&&current.procurement.phase==='initial_invoice','same VM durably associated, no invoice on create');
        if(capsCase){const expectedLimits={...(isCustom?custom:fixed).limits};if(isCustom)expectedLimits.network_mbps=selectedResources.network_mbps;assert.deepEqual(returnedTemplate(machines[0].template).limits,expectedLimits,'matching inherited caps retain only the explicit network override');inheritedCapChecks++;}
        if(unknownQuote){
          for(const mode of ['missing','malformed','unavailable']){
            quoteResponseMode=mode==='unavailable'?null:mode;unavailableQuote=mode==='unavailable';
            current=await action({action:'resume'});
            check(current.store_error&&current.procurement.vm_id===11&&!current.procurement.billing,'unknown initial quote pauses with the same machine');
            current=await action({action:'initial_invoice'});
            check(current.store_error&&!current.procurement.billing,'missing displayed quote cannot authorize issuance');
            check((effects[invoiceRoute]??0)===0,'unknown quote sends no invoice mutation');
          }
          await reload();await restoredAccount();quoteResponseMode=null;unavailableQuote=false;current=await action({action:'resume'});
          check(current.procurement.billing?.vm_id===11,'read-only recovery establishes a displayed initial quote');
        }
        check(current.procurement.billing?.vm_id===11,'initial one-period Lightning quote saved for the associated VM');
        const displayedBilling=structuredClone(current.procurement.billing);
        await reload();
        if (!localJourney) check((await setKey(other)).store_error,'account binding after reload');
        await restoredAccount();
        assert.deepEqual((await report()).procurement.billing,displayedBilling);
        if(scenario==='quote-change'){
          quoteVersion=1;current=await clickInitialInvoice();
          check(current.store_error&&current.procurement.billing?.terms?.amount===2000000&&(effects[invoiceRoute]??0)===0,'changed Lightning quote requires another explicit approval before invoice dispatch');
          check(await evaluate("/The provider changed the price from .+ to .+ Nothing is charged yet: press Get Lightning invoice again/.test(document.querySelector('#tau-provider-progress').textContent)"),'the changed price is said in words');
          const firstChangedBilling=structuredClone(current.procurement.billing);
          for(const missing of [undefined,null]){
            current=await action({action:'initial_invoice',billing:missing});
            check(current.store_error&&(effects[invoiceRoute]??0)===0,'missing displayed billing cannot authorize an invoice');
          }
          current=await action({action:'initial_invoice',billing:displayedBilling});
          check(current.store_error&&(effects[invoiceRoute]??0)===0,'stale displayed billing approval cannot issue an invoice');
          assert.deepEqual(current.procurement.billing,firstChangedBilling);
          await reload();await restoredAccount();
          check(!await evaluate("document.querySelector('#tau-provider-progress').textContent.includes('The provider changed the price')"),'no price change is claimed before a press');
          quoteVersion=2;current=await clickInitialInvoice();
          check(current.store_error&&current.procurement.billing?.terms?.amount===3000000&&(effects[invoiceRoute]??0)===0,'reloaded quote changes remain read-only until renewed approval');
          current=await action({action:'initial_invoice',billing:firstChangedBilling});
          check(current.store_error&&(effects[invoiceRoute]??0)===0,'reloaded stale displayed billing cannot authorize an invoice');
          unavailableQuote=true;current=await action({action:'initial_invoice'});
          check(current.store_error&&(effects[invoiceRoute]??0)===0,'unavailable current quote cannot use a stale displayed quote');unavailableQuote=false;
        }
        if(scenario==='quote-unavailable'){
          unavailableQuote=true;current=await action({action:'initial_invoice'});
          check(current.store_error&&(effects[invoiceRoute]??0)===0,'unavailable initial quote sends no invoice');
          await reload();await restoredAccount();current=await action({action:'initial_invoice'});
          check(current.store_error&&(effects[invoiceRoute]??0)===0,'quote unavailability persists safely through reload');unavailableQuote=false;
        }
        if(scenario.startsWith('counter-')){await message({fixture:{dispatchControl:scenario==='counter-identical'?{}:{authorization:fixtureAuthorization(secret,providerOrigin+'/api/v1/vm/11/renew?method=lightning&intervals=1','GET',Buffer.alloc(0),'fresh-invoice-counter')}}});await wait('events.some(e=>e.fixture_ack)');}
        current=localJourney||scenario==='quote-change'?await clickInitialInvoice():await action({action:'initial_invoice'});
        if (refusedInvoice) {
          const unusable = 'The provider sent an invoice this page couldn’t use. Nothing was paid through this page for that invoice.';
          check(current.store_error === unusable, 'the refused invoice is explained in plain words');
          await reload();
          await wait(`reports.at(-1)?.store_error === ${JSON.stringify(unusable)}`);
          const recovery = await evaluate("document.querySelector('#tau-provider-progress').textContent");
          check(recovery.includes('Check the order again') && recovery.includes('contact the machine provider at ' + providerOrigin),
            'reload shows recovery guidance and the provider contact');
          current = await report();
          check(!current.procurement.payment && !current.procurement.stop && !current.procurement.can_cancel_unpaid,
            'the refused invoice is absent and no unverified stop is offered');
          check(count(createRoute) === 1 && count(invoiceRoute) === 1, 'reload performs no second creation or issuance');
          if (process.env.FARSEED_REFUSAL_SCREENSHOT) {
            await invoke(() => document.querySelector('#tau-provider-progress').scrollIntoView({block:'center'}));
            const shot = await call('Page.captureScreenshot', {format:'png'}, sessionId);
            await writeFile(process.env.FARSEED_REFUSAL_SCREENSHOT, Buffer.from(shot.data, 'base64'));
          }
          console.log(JSON.stringify({scenario,checks:'passed'}));break qualification;
        }
        if (lostInvoiceJourney) {
          check(await evaluate("document.querySelector('#tau-provider-progress').innerText.includes('The outcome of your invoice request is unknown.')"),
            'visible diagnostic reports the unknown invoice outcome');
          check(current.store_error?.includes('The page asks the browser to send one request per attempt.'),
            'diagnostic describes the page dispatch without claiming a wire count');
        } else if (lostInvoice) check(/outcome.*unknown/i.test(current.store_error??''),'lost invoice diagnostic preserves unknown outcome');
        if(lostInvoice){
          const savedBilling=structuredClone(current.procurement.billing),quoteReads=count('GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1');
          if (lostInvoiceJourney) {
            const historyRoute = 'GET /api/v1/vm/11/payments?limit=100&offset=0';
            const readsBeforeReopen = count(historyRoute);
            check(current.procurement.phase === 'invoice_uncertain' && !current.procurement.payment,
              'lost reply retains a pending invoice intent without a payment identity');
            quoteVersion=1;
            await reload();
            await wait(`reports.at(-1)?.procurement?.payment?.id === "${fixturePaymentId}"`);
            current=await report();
            check(count(historyRoute)>readsBeforeReopen, 'reopen reconciles the saved invoice from payment history');
            check(count(createRoute)===1 && count(invoiceRoute)===1, 'reopen transmits no second order or invoice');
            console.log('Lost invoice response: outcome unknown, reopened and reconciled the one saved invoice');
          } else current=await action({action:'initial_invoice'});
          assert.deepEqual(current.procurement.billing,savedBilling);
          check(count('GET /api/v1/vm/11/renew/quote?method=lightning&intervals=1')===quoteReads,'possibly issued invoice reconciles with frozen quote without requoting');
        }
        if(['empty-invoice','multiple-invoice','incomplete-invoice','conflicting-invoice'].includes(scenario)){
          await reload();await restoredAccount();await action({action:'initial_invoice'});await action({action:'resume'});check((await report()).procurement.phase==='invoice_uncertain','ambiguous invoice evidence stays uncertain');check(!(await report()).procurement.payment,'no ambiguous payment identity associated');
        }else{
          check(current.procurement.payment?.id===fixturePaymentId,'initial payment linked durably');
          check(payments[0].created.endsWith('.999999999Z')&&payments[0].expires.endsWith('.999999999Z'),'invoice issuance has nanosecond precision');
          check(count(`GET /api/v1/payment/${fixturePaymentId}`)>0,'later database payment read crosses the precision change');
          assert.deepEqual(current.procurement.payment,databasePayment(payments[0]));
          check(current.procurement.payment.currency==='BTC'&&current.procurement.payment.time===periodSeconds,'initial payment matches the provider Lightning quote currency and duration');
          if(planCurrency!=='BTC')check(current.procurement.selection.charge.currency===planCurrency&&current.procurement.billing.terms.currency==='BTC','fiat selected plan uses separately quoted Lightning billing terms');
          check(await evaluate(`document.body.textContent.includes('tax 230000')&&document.body.textContent.includes('processing fee 10000')&&document.body.textContent.includes(${JSON.stringify(localJourney?'Automatic renewal: on':'policy: enabled')})`),'invoice tax fee and actual auto-renewal display');
          if(readinessCase) {
            const inspect=async()=>{await evaluate('events=events.filter(e=>!e.fixture_journal)');await message({fixture:{journal:'readiness-inspection'}});return wait('events.find(e=>e.fixture_journal)?.fixture_journal');};
            const clock=async value=>{readinessClock=value;await message({fixture:{readinessClock:value}});await wait(`events.some(e=>e.fixture_ready_clock===${value})`);};
            const tick=async()=>{const n=await evaluate('events.filter(e=>e.fixture_ready_tick).length');await message({fixture:{readinessTick:true}});await wait(`events.filter(e=>e.fixture_ready_tick).length>${n}`);};
            await collectDispatches();const mutations=structuredClone(mutationDispatches());
            const beforePaid=await inspect();
            const rawBefore=await report();await action({action:'readiness_check'});assert.deepEqual((await inspect()).procurement_counts,beforePaid.procurement_counts,'unpaid action has no procurement records');
            paid=true;await action({action:'payment_check'});current=await report();
            const paidAt=current.procurement.paid_at;assert.ok(Number.isSafeInteger(paidAt));
            await collectDispatches();const paidReads=count(`GET /api/v1/payment/${fixturePaymentId}`);const traffic=dispatches.length;
            const originCounts=(await inspect()).procurement_counts;
            await clock((paidAt+2)*1000);
            if(scenario==='readiness-reordered') {
              publication=true;await message({fixture:{hold:'procurement_readiness_observed'}});await message({fixture:{readinessTick:true}});await wait("events.some(e=>e.fixture_point==='procurement_readiness_observed')");
              reverseKeys=true;await reload();await wait('reports.at(-1)?.procurement?.target');
              const after=await inspect();assert.equal(after.procurement_counts.observation,(originCounts.observation??0)+1,'reordered same-set reading is skipped');assert.equal(after.procurement_counts.handoff,1,'skipped reordered reading reaches accepted Handoff');
            } else if(scenario==='readiness-reload') {
              await tick();publication=true;await clock((paidAt+10801)*1000);await collectDispatches();const before=dispatches.length;await reload();
              await wait("document.querySelector('#tau-step-machine-status').textContent.includes('First contact is stopped')");await action({action:'resume'});assert.equal(dispatches.length,before,'new worker deadline blocks automatic and explicit reads despite valid published pin');assert.ok(!(await report()).procurement.target);
            } else {
              readinessState='starting';await tick();check(await evaluate("document.querySelector('#tau-step-machine-status').textContent.includes('provider is starting')"),'actual provider-start wait is named');
              readinessState='running';await clock((paidAt+62)*1000);await tick();
              const before=await inspect(), checked=(await report()).readiness.checked_at;
              for(let n=2;n<5;n++){await clock((paidAt+2+60*n)*1000);await tick();}
              const after=await inspect();assert.equal(after.procurement_counts.observation,before.procurement_counts.observation,'unchanged automatic readings append zero procurement Observations');assert.equal(after.provider_protection,before.provider_protection+3,'each request retains its own protection record');assert.ok((await report()).readiness.checked_at>checked,'report-only last-check time advances');
              publication=true;machines[0].ip_assignments=[];await clock((paidAt+302)*1000);await tick();
              check(await evaluate("document.querySelector('#tau-step-machine-status').textContent.includes('allocated IPv4')&&!document.querySelector('#tau-step-machine-status').textContent.includes('host key has not appeared')"),'valid pin with missing address names the address wait');
              const beforeRefusal=(await inspect()).procurement_counts.observation;
              transport='malformed';await clock((paidAt+362)*1000);await tick();
              check(await evaluate("document.querySelector('#tau-step-machine-status').textContent.includes('Readiness read refused')"),'refused fresh reading names refusal rather than a provider wait');
              assert.equal((await inspect()).procurement_counts.observation,beforeRefusal,'malformed fresh reading refuses before observation suppression');
              transport=null;publication=false;machines[0].ip_assignments=[{id:1,ip:'192.0.2.10/24',gateway:'192.0.2.1'}];await clock((paidAt+422)*1000);await tick();
              await message({lifecycle:'hidden'});await wait("events.some(e=>e.fixture_lifecycle==='hidden')");check(await evaluate("document.querySelector('#tau-step-machine-status').textContent.includes('reads are not running')"),'hidden page names local inactivity');
              const reads=count('GET /api/v1/vm/11');await clock((paidAt+483)*1000);await message({lifecycle:'visible'});await wait(`reports.at(-1)?.readiness?.checked_at===${(paidAt+483)*1000}`);assert.equal(count('GET /api/v1/vm/11'),reads+1,'one immediate visible return read');
              await message({fixture:{clearProvider:true}});await wait('events.some(e=>e.fixture_provider_cleared)');
              check(await evaluate("document.querySelector('#tau-step-machine-status').textContent.includes('provider key is missing')"),'missing provider key names local inactivity');
              const keylessReads=count('GET /api/v1/vm/11'), keylessRecords=(await inspect()).records;
              await action({action:'readiness_check'});assert.equal(count('GET /api/v1/vm/11'),keylessReads);assert.equal((await inspect()).records,keylessRecords,'keyless automatic boundary has no setup or protection write');
              await click('#tau-lock');await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");check(await evaluate("document.querySelector('#tau-step-machine-status').textContent.includes('reads are not running')"),'locked page names local inactivity');
              await invoke(()=>{document.querySelector('#tau-passphrase').value='provisioning fixture passphrase';document.querySelector('#tau-unlock').click();});await wait(`reports.at(-1)?.readiness?.checked_at===${(paidAt+483)*1000}`);assert.equal(count('GET /api/v1/vm/11'),keylessReads+1,'one immediate Unlock read after restoring the provider key');
              publication=true;await clock((paidAt+543)*1000);await tick();await wait('reports.at(-1)?.procurement?.target');
              assert.equal((await inspect()).procurement_counts.handoff,1,'zero presses reach saved Handoff');
            }
            assert.equal(count(`GET /api/v1/payment/${fixturePaymentId}`),paidReads,'post-paid automatic traffic has zero payment rereads');
            assert.deepEqual(mutationDispatches(),mutations,'automatic readiness has no side-effecting routes');
            await collectDispatches();assert.ok(dispatches.slice(traffic).every(d=>d.method==='GET'&&d.path==='/api/v1/vm/11'),'automatic traffic is VM readiness only');
            const finalCounts=(await inspect()).procurement_counts;for(const kind of ['approved','registration_sent','invoice_sent','payment'])assert.equal(finalCounts[kind],originCounts[kind],'readiness cannot append '+kind);
            assert.deepEqual(errors,[],'all loopback protocol requests were admitted');assert.equal(readinessNonces.size,readinessAuthorizations,'every authorization has a fresh nonce');
            check(true,'paid readiness, deadline, suppression and protocol boundaries hold');
            console.log(JSON.stringify({scenario,rawHttp:counts,dispatches,distinctAuthorizations:used.size}));break qualification;
          }
          if(scenario==='payment-poll'){
            const mutations=structuredClone(mutationDispatches()),reads=count(`GET /api/v1/payment/${fixturePaymentId}`);
            check(await evaluate(`document.querySelector('#tau-provider-progress a')?.getAttribute('href')==='lightning:${payments[0].data.lightning}' && document.querySelector('#tau-provider-progress [data-invoice-expires]').textContent.includes('minutes left')`),'saved machine invoice has its wallet link and countdown');
            await invoke(()=>Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{globalThis.fixtureCopied=value;}}}));
            await invoke(()=>[...document.querySelectorAll('#tau-provider-progress button')].find(b=>b.textContent==='Copy').click());
            await wait('globalThis.fixtureCopied');check(await evaluate('fixtureCopied')===payments[0].data.lightning,'machine Copy uses the recorded invoice');
            await sleep(5200);check(count(`GET /api/v1/payment/${fixturePaymentId}`)>reads,'automatic payment status read');
            await wait('reports.filter(r=>r.payment_timer).length>=3');
            const pollReports=await evaluate('reports.filter(r=>r.payment_timer).slice(-2)');
            const pollContents=pollReports.map(({payment_timer,...content})=>{assert.equal(payment_timer,true,'payment timer tag survives publication');return content;});
            const unchangedMachinePollsEqual=JSON.stringify(pollContents[0])===JSON.stringify(pollContents[1]);
            console.log(JSON.stringify({unchangedMachinePollsEqual,pollReports}));
            assert.deepEqual(pollContents[0],pollContents[1],'unchanged machine payment polls compare equal despite durable payment appends');
            assert.deepEqual(mutationDispatches(),mutations,'payment polling creates no machine or invoice and never calls renewal');
            paid=true;await wait('reports.at(-1)?.procurement?.payment?.is_paid');current=await report();
            await wait('reports.at(-1)?.procurement?.target');current=await report();
            const paidReads=count(`GET /api/v1/payment/${fixturePaymentId}`);await message({lifecycle:'hidden'});await message({lifecycle:'visible'});await wait("events.some(e=>e.fixture_lifecycle==='visible')");check(count(`GET /api/v1/payment/${fixturePaymentId}`)===paidReads,'paid automatic readiness never rereads payment');
            assert.deepEqual(mutationDispatches(),mutations,'paid observation has no mutation');
          }
          if (invoiceExpiryDisplay) {
            check(current.procurement.payment.is_paid === false && current.procurement.recovered_invoice_deadline_ms === undefined,
              'normal unpaid invoice is saved before testing expiry');
            const display = () => invoke(() => {
              const panel = document.querySelector('#tau-provider-progress');
              const buttons = [...panel.querySelectorAll('button')];
              return {
                text:panel.innerText,
                wallet:!!panel.querySelector('a[href^="lightning:"]'),
                copy:buttons.some(button=>button.textContent==='Copy'),
                countdown:!!panel.querySelector('[data-invoice-expires]'),
                checkNow:buttons.some(button=>button.textContent==='Check now' && !button.disabled),
              };
            });
            const deadline = current.procurement.invoice_deadline_ms;
            const closeDeadline = Math.floor(Date.parse(current.procurement.payment.expires) / 1000) * 1000;
            check(deadline === closeDeadline - 120000, 'signed expiry precedes the provider deadline');
            await click('#tau-redisplay');
            await wait("document.querySelector('#tau-store').dataset.state==='locked'");
            await invoke(now => { Date.now = () => now; }, deadline - 1);
            await invoke(() => {
              document.querySelector('#tau-passphrase').value = 'provisioning fixture passphrase';
              document.querySelector('#tau-unlock').click();
            });
            const seedWordsVisible = "document.querySelectorAll('#tau-seed-backup-words > li').length===12";
            await wait(seedWordsVisible);
            const before = await display();
            check(before.text.includes('Invoice awaiting payment') && before.wallet && before.copy && before.countdown,
              'normal invoice offers payment before expiry');
            check(await evaluate("document.querySelector('#tau-provider-close').hidden"), 'Close is hidden before expiry');
            await invoke(now => { Date.now = () => now; }, deadline);
            await wait("document.querySelector('#tau-provider-progress').innerText.includes('Invoice expired')");
            const after = await display();
            check(!after.wallet && !after.copy && !after.countdown, 'expired invoice loses payment controls');
            check(await evaluate("document.querySelector('#tau-provider-close').hidden"), 'signed expiry alone does not make Close available');
            check(await evaluate(seedWordsVisible), 'invoice expiry leaves the seed backup words visible');
            await invoke(now => { Date.now = () => now; }, deadline - 1);
            await click('#tau-seed-backup-answer');
            await wait("!document.querySelector('#tau-seed-backup-skip').disabled");
            await click('#tau-seed-backup-skip');
            await wait("document.querySelector('#tau-seed-backup').hidden");
            const machineHeading = () => evaluate("document.querySelector('#tau-step-machine-status').textContent");
            check((await machineHeading()).includes('Waiting for payment'), 'the machine step shows payment pending before expiry');
            await invoke(now => { Date.now = () => now; }, deadline);
            await wait("document.querySelector('#tau-step-machine-status').textContent.includes('invoice has expired')");
            check((await display()).checkNow, 'expired invoice keeps Check now after seed backup');
            await invoke(now => { Date.now = () => now; }, closeDeadline);
            await wait("!document.querySelector('#tau-provider-close').hidden");
            check(approvalWait.visible && approvalWait.text.includes('expires unpaid') && approvalWait.text.includes('purchase stays open') &&
              approvalWait.text.includes('provider deletes the machine') && approvalWait.text.includes('about an hour after') &&
              approvalWait.text.includes('Close purchase'),
              'purchase approval visibly explains the deletion wait');
            check(before.text.includes(approvalWait.text) && after.text.includes(approvalWait.text),
              'invoice panel repeats the approval warning before and after expiry');
          } else if(scenario==='expired-invoice') {await sleep(1100);current=await action({action:'resume'});check(current.store_error.includes('expired'),'expired invoice pauses without reissue');}
          else{
            if (localJourney) {
              check(await evaluate(`document.querySelector('#tau-provider-progress [href="lightning:${payments[0].data.lightning}"]')?.checkVisibility()`), 'synthetic invoice visibly awaits payment');
              await click('#fixture-pay');
              await wait("document.querySelector('#fixture-pay-status').textContent === 'Synthetic payment recorded'");
              await wait('reports.at(-1)?.procurement?.phase === "handed_off"');
              current = await report();
            } else {
              paid=true;if(scenario==='later-image')machines[0].image={...image,id:9};if(capsLater)capsBad=true;if(transferPhase==='later')transferBad=true;if(cpuCase&&cpuPhase==='later')cpuBad=true;current=await action({action:'resume'});
            }
            if(transferPhase==='later'){
              check(current.store_error&&current.procurement.vm_id===11&&!current.poc_targets?.length,'later transfer cap refuses published-pin readiness');transferChecks++;
              await reload();await restoredAccount();current=await action({action:'resume'});
              check(current.store_error&&current.procurement.vm_id===11&&!current.poc_targets?.length,'later transfer contradiction survives reload');transferChecks++;
              assert.deepEqual(current.procurement.identity,identity);check((effects[createRoute]??0)===1&&(effects[invoiceRoute]??0)===1,'later transfer contradiction cannot reorder or reissue');
              transferBad=false;current=await action({action:'resume'});
            }
            if(capsLater){
              for(const variant of ['mismatched','missing']){
                capsBad=true;capsVariant=variant;current=await action({action:'resume'});check(current.store_error&&current.procurement.vm_id===11&&!current.poc_targets?.length,'later inherited cap contradiction refuses published-pin readiness');inheritedCapChecks++;assert.deepEqual(current.procurement.identity,identity);check((effects[createRoute]??0)===1&&(effects[invoiceRoute]??0)===1,'later cap contradiction cannot reorder or reissue');await reload();await restoredAccount();
              }
              capsBad=false;current=await action({action:'resume'});
            }
            if(cpuCase&&cpuPhase==='later'){
              check(current.store_error&&current.procurement.vm_id===11&&!current.poc_targets?.length,'later CPU contradiction refuses published-pin readiness');
              await reload();await restoredAccount();
              for(const variant of cpuVariants){
                cpuVariant=variant;current=await action({action:'resume'});
                check(current.store_error&&current.procurement.vm_id===11&&!current.poc_targets?.length,'later missing or conflicting CPU evidence preserves associated identity');
                assert.deepEqual(current.procurement.identity,identity);
              }
              cpuBad=false;current=await action({action:'resume'});
            }
            if(scenario==='later-image'){check(current.store_error&&!current.poc_targets?.length,'later mismatched image refuses readiness');await reload();await restoredAccount();current=await action({action:'resume'});check(current.store_error&&current.procurement.vm_id===11&&!current.poc_targets?.length,'later mismatch preserves associated identity across replay');}else{
            if(scenario==='publication'){check(current.store_error.includes('published host key'),'empty publication truthfully waits');check(!current.poc_targets?.length,'empty publication cannot contact');publication=true;current=await action({action:'resume'});}
            check(current.procurement.phase==='handed_off','published pin handoff');
            assert.deepEqual(current.procurement.publication.host_ssh_keys.map(key=>key.key_type),['ecdsa-sha2-nistp256','ssh-ed25519','ssh-rsa']);
            assert.deepEqual(current.procurement.publication.selected_key,hostKey);check(current.poc_targets[0].pin===hostPin&&current.poc_targets[0].host==='192.0.2.10'&&current.poc_targets[0].user==='arch'&&current.poc_targets[0].elevation==='sudo -n','actual pinned immutable target');assert.deepEqual(current.procurement.identity,identity);
            check((await control({inspect:true})).contacts===0,'no contact before ordinary relay and runner approvals');
            const savedTarget=structuredClone(current.procurement.target);
            if(originCase)check(current.procurement.publication.origin===providerOrigin,'Handoff provenance uses bound origin');
            await reload();if(originCase)await setOrigin(alternateOrigin);await restoredAccount();current=await action({action:'resume'});check(current.procurement.phase==='handed_off','handoff reload replays same target');
            if(originCase){assert.deepEqual(current.procurement.target,savedTarget);assert.deepEqual(current.procurement.identity,identity);check(current.procurement.origin===providerOrigin&&current.procurement.publication.origin===providerOrigin,'replayed Handoff retains authority');originChecks++;}
            if (!localJourney) await control({keys:current.procurement.public_keys});
            if(scenario==='restored-rental'){
              const reached=async()=>{const seen=await control({inspect:true});return {contacts:seen.contacts,logins:seen.authentication.length};};
              const connect=async()=>{
                const request=randomBytes(8).toString('hex');
                await message({devices:{ask:{kind:'keys',machine:'machine-a'},request}});
                const reply=await wait(`outputs.find(e=>e.devices?.request==='${request}')?.devices`);
                return {reply,...await reached()};
              };
              await message({server_list:true});
              const list=(await wait('outputs.find(e=>e.server_list)?.server_list')).code;
              await connect();
              await click('#tau-lock');await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
              await message({erase_vault:true});check((await wait('outputs.find(e=>"vault_erased" in e)')).vault_erased===true,'the closed vault is erased');
              await call('Page.reload',{},sessionId);await wait("reports.at(-1)?.store_state==='none'");
              const bought=await reached();check(bought.contacts>0&&bought.logins>0,'the rental was reached before the restore: '+JSON.stringify(bought));
              await invoke((words,list)=>{const bytes=text=>new TextEncoder().encode(text);
                workers.at(-1).postMessage({restore:{words:bytes(words),list,passphrase:bytes('provisioning fixture passphrase')}});},recoveryWords,list);
              await wait("reports.at(-1)?.store_state==='unlocked'||reports.at(-1)?.store_error");
              check(!(await report()).store_error,'the vault is restored: '+(await report()).store_error);
              // The server and the relay already take the restored vault's keys: only the hold keeps it away.
              await message({poc_public_keys:{machine:'machine-a'}});await control({keys:await wait('reports.at(-1)?.poc_keys')});
              const held=async what=>{
                const server=(await report()).poc_targets[0],refused=await connect();
                check(refused.contacts===bought.contacts&&refused.logins===bought.logins,'nothing contacts it '+what+': '+JSON.stringify(refused));
                check(server.pin===hostPin&&server.host_key_hold,'the restored rental is held '+what);
                check(refused.reply.error===server.host_key_hold,'its connection is refused in the same words '+what+': '+JSON.stringify(refused.reply));
                const n=await evaluate('reports.length');await message({poc_bind:{machine:'machine-a'}});await wait(`reports.length>${n}`);
                check((await report()).store_error?.includes(server.host_key_hold)&&!(await report()).sessions?.length,'no session starts '+what);
                check((await reached()).contacts===bought.contacts,'a session start contacts nothing '+what);
                return server;
              };
              const reads=count('GET /api/v1/vm/11');
              check((await held('after the restore')).host_key_check===true,'the page may ask the provider');
              const refused=await action({action:'verify_host_keys',machine:'machine-a'});
              check(refused.store_error?.includes('does not hold the provider account')&&count('GET /api/v1/vm/11')===reads,'a vault without the account asks nobody');
              check(!refused.provider_configuration.key_set,'and makes no new account');
              // A new account is not the one that rented it, until the provider moves the rental there.
              account=null;purged=true;const fresh=await action({action:'catalogue'});
              check(!fresh.store_error&&fresh.provider_configuration.key_set,'the restored vault makes its own account: '+fresh.store_error);
              await invoke(()=>document.querySelector('#m2-home-machines [data-machine-name="machine-a"]').click());
              await wait("document.querySelector('#m12-verify-keys').checkVisibility()");
              const press=async()=>{await sleep(1100);const n=await evaluate('reports.length');await click('#m12-verify-keys');await wait(`reports.length>${n}`);await wait("!document.querySelector('#m12-access-state').textContent.startsWith('Working')");};
              const said=()=>evaluate("document.querySelector('#m12-access-state').textContent");
              await press();
              check((await said()).includes('does not hold the provider account'),'another account confirms nothing: '+await said());
              await held('after another account asked');
              purged=false;publication=false;await press();
              check((await said()).includes('published host key'),'an empty set says to check again: '+await said());
              await held('after an incomplete answer');
              publication=true;await press();
              check((await said()).includes('confirmed'),'the page says the keys were confirmed: '+await said());
              check(!(await report()).poc_targets[0].host_key_hold&&await evaluate("document.querySelector('#m12-verify-keys').hidden"),'the hold and its button are gone');
              // The page looks at a server it may reach without being asked.
              let again=await reached();for(let tries=0;tries<200&&again.logins===bought.logins;tries++){await sleep(100);again=await reached();}
              check(again.contacts>bought.contacts&&again.logins>bought.logins,'the confirmed rental is reached: '+JSON.stringify(again));
              console.log(JSON.stringify({scenario,checks:'passed'}));break qualification;
            }
            await wait("!document.querySelector('#tau-poc-inference-form button').disabled");
            await invoke((url,key)=>{document.querySelector('#tau-poc-endpoint').value=url;document.querySelector('#tau-poc-model').value='fixture-a';document.querySelector('#tau-poc-key').value=key;document.querySelector('#tau-poc-inference-form').requestSubmit();},connectInference,inference);
            await wait('reports.at(-1)?.poc_configuration?.key_set').catch(async error => {
              if (localJourney) console.error(JSON.stringify(await evaluate("({online:navigator.onLine, keyStatus:document.querySelector('#tau-poc-key-status').textContent, error:reports.at(-1)?.store_error})")));
              throw error;
            });
            if(scenario==='mismatched-host')await control({wrong_host_key:true});
            // The whole task runs on the machine's other published key, which this browser verifies as well.
            if(scenario==='fixed')await control({ecdsa_host_key:true});
            await invoke(()=>{document.querySelector('#tau-poc-targets [data-start-goal]').value='Check a small service';[...document.querySelectorAll('#tau-poc-targets button')].find(b=>b.textContent==='Start session machine-a').click();});await wait('reports.at(-1)?.tasks?.length===1');await wait("document.querySelector('[data-requirements-decision=approve]')").catch(async error => {
              if (localJourney) {
                const task = (await report()).tasks[0];
                console.error(JSON.stringify({status:task.status, pause:task.pause_reason, beforeSetup:task.before_setup, pending:task.pending, counts, errors}));
              }
              throw error;
            });
            if(scenario==='pending-custody')await message({fixture:{hold:'poc_model_return'}});
            await click('[data-requirements-decision=approve]');await wait("!document.querySelector('[data-requirements-decision=approve]')");
            const resumeTask=async()=>{const count=await evaluate('events.filter(e=>e.fixture_task_complete).length');await invoke(()=>[...document.querySelectorAll('[data-task] button')].find(b=>b.textContent==='Resume').click());await wait(`events.filter(e=>e.fixture_task_complete).length>${count}`);};
            if(scenario==='pending-custody'){
              const responseRun=await evaluate('events.filter(e=>e.fixture_task_complete).length');await wait("events.some(e=>e.fixture_point==='poc_model_return')");
              check((await setKey(secret)).store_error?.includes('command response pending'),'provider credential entry respects pending command response');
              const before=count('GET /api/v1/vm/templates');check((await action({action:'catalogue'})).store_error?.includes('command response pending'),'provider reads respect pending command response');check(count('GET /api/v1/vm/templates')===before,'no auth-filter inventory change while response pending');
              await message({fixture:{release:'poc_model_return'}});
              await wait(`events.filter(e=>e.fixture_task_complete).length>${responseRun}`);
            }
            await wait("['complete','paused'].includes(reports.at(-1)?.tasks?.[0]?.status) && reports.at(-1)?.tasks?.[0]?.requests>0");
            if (impaired) {
              const task = (await report()).tasks[0];
              check(faultApplied && delayed > 0 && stalled > 0, 'the link was delayed, stalled and disconnected');
              check(task.status === 'paused' && !task.verdict && task.completed.length > 0,
                'a dropped link preserves the completed setup command and cannot establish delivery');
              const text = await invoke(id => document.querySelector(`[data-task="${id}"]`)?.innerText ?? '', task.id);
              check(/paused|waiting/i.test(text) && /connection|reply|verification|check/i.test(text)
                && !text.includes('a reason it cannot explain'), 'the task card names the interruption');
              check(impaired === 'browser-inference' || refused > 0, 'verification reached the disconnected link');
              cut = false;
              if (impaired !== 'browser-inference') {
                const revision = task.revision;
                await invoke(() => [...document.querySelectorAll('[data-task] button')]
                  .find(button => button.textContent === 'Prepare complete re-check').click());
                await wait(`reports.at(-1)?.tasks?.[0]?.revision > ${JSON.stringify(revision)}`);
              }
              console.log(`Link ${impaired}: ${delayed} delayed chunks, ${stalled} longer stalls, disconnected with the task paused.`);
            }
            if (upgradeFrom) {
              const before = await report();
              const task = before.tasks[0];
              check(task.status === 'paused' && !task.verdict && task.completed.length > 0,
                'the old app saved a paused task after doing work and before verification');
              const savedServers = () => evaluate("[...document.querySelectorAll('#m2-home-machines [data-machine-name]')].map(row => row.dataset.machineName)");
              const servers = await savedServers();
              check(servers.includes('machine-a'), 'the old app lists the saved server on Home');
              const journal = await journalMetadata(1);
              const launched = (await control({inspect: true})).launches.length;
              const fields = ({identity, vm_id, payment, billing, target, publication}) => ({identity, vm_id, payment, billing, target, publication});
              upgraded = true;
              await reload();
              const after = await report();
              assert.deepEqual(fields(after.procurement), fields(before.procurement), 'rental, invoice and published identity survive');
              // A newer build may tell more of a server; everything the earlier one told stays.
              const told = after.poc_targets.map((server, index) => Object.fromEntries(Object.keys(before.poc_targets[index] ?? {}).map(name => [name, server[name]])));
              assert.deepEqual(told, before.poc_targets, 'pinned server survives');
              assert.deepEqual(await savedServers(), servers, 'the saved server list stays on Home');
              assert.deepEqual(after.sessions.map(s => s.identity), before.sessions.map(s => s.identity), 'same session journal');
              const reopened = after.tasks.find(row => row.id === task.id);
              check(reopened?.status === 'paused' && !reopened.verdict, 'the same task stays paused with no verdict');
              assert.deepEqual(reopened.completed, task.completed, 'earlier command outcomes survive');
              check((await journalMetadata(1)).records >= journal.records, 'the authenticated journal kept its records');
              assert.equal((await control({inspect: true})).launches.length, launched, 'unlock does not repeat prior work');
              await invoke((url, key) => {
                document.querySelector('#tau-poc-endpoint').value = url;
                document.querySelector('#tau-poc-model').value = 'fixture-a';
                document.querySelector('#tau-poc-key').value = key;
                document.querySelector('#tau-poc-inference-form').requestSubmit();
              }, providerOrigin + '/inference', inference);
              await wait('reports.at(-1)?.poc_configuration?.key_set');
              console.log('Upgrade kept the vault, saved server, session, paused task, rental and purchase records.');
            }
            if(scenario==='mismatched-host'){
              await wait("reports.at(-1)?.tasks?.[0]?.pause_reason?.includes('host-key')");check((await control({inspect:true})).launches.length===0,'mismatched first host key refuses execution');
            }else{
              for(let step=0;step<4&&(await report()).tasks[0].status!=='complete';step++)await resumeTask();
              const status=await report();check(status.tasks[0].status==='complete',JSON.stringify({reason:status.store_error,pause:status.tasks[0].pause_reason,status:status.tasks[0].status,modelCalls,errors}));const observed=await control({inspect:true});check(observed.launches.length>=2,'existing runner executes and verifies through real local SSH');check(observed.host_key_offers.length>0&&observed.host_key_offers.every(offer=>offer==='ssh-ed25519,ecdsa-sha2-nistp256'),'only host keys this browser verifies are offered, never RSA: '+JSON.stringify(observed.host_key_offers));check(observed.execs.every(e=>e.startsWith('sudo -n sh -c')),'existing whole-script elevation preserved');
              if (localJourney) {
                const verdict = 'Delivered (service and TCP checks only)';
                assert.equal(status.tasks[0].verdict, verdict);
                check(await invoke(({id,verdict}) => [...document.querySelectorAll('[data-task] > p')]
                  .some(p => p.parentElement.dataset.task === id && p.textContent === verdict && p.checkVisibility()),
                {id:status.tasks[0].id,verdict}), 'purchased machine has a visible Delivered verdict');
                check(status.tasks[0].machine === 'machine-a' && status.poc_targets[0].pin === hostPin,
                  'delivered task uses the purchased machine and its published pin');
                const checked = status.tasks[0].verification.map(read => read.command);
                assert.deepEqual(checked, ["systemctl is-active -- 'fixture-service'.service",
                  "systemctl is-enabled -- 'fixture-service'.service", 'ss -H -n -l -t -u']);
                if (!impaired) assert.equal(observed.launches.length, 3, 'one before-setup read, one setup job and one batch of verification reads');
                assert.equal(observed.launches.filter(job => job.command === setupCommand).length, 1);
                console.log(verdict);
                console.log(JSON.stringify({sshCommands:['ss -H -n -l -t -u', setupCommand, ...checked]}));
              }
              if(scenario==='fixed'){await control({wrong_host_key:true});await message({fixture:{command:true}});const refusal=await wait('events.find(e=>e.fixture_command)?.fixture_command');check(JSON.stringify(refusal).toLowerCase().includes('host'),'later mismatching host key refuses');const later=await control({inspect:true});check(later.launches.length===observed.launches.length&&later.authentication.length===observed.authentication.length,'later mismatch never authenticates or launches');}
            }
            }
          }
        }
        check((effects[createRoute]??0)===1,'exactly one accepted create');check((effects[invoiceRoute]??0)===(scenario==='counter-fresh'?2:1),'initial invoice accepted effects');
      }
    }
  }
  let protectedRelayCount=0;
  if(scenario==='relay-deployment') {
    await evaluate('events=events.filter(e=>!e.fixture_probe)');
    await message({fixture:{probe:relayForms}});
    const protectedRelay=await wait('events.find(e=>e.fixture_probe)?.fixture_probe');
    protectedRelayCount=protectedRelay.length;
    check(Array.isArray(protectedRelay)&&protectedRelay.length===relayForms.length&&protectedRelay.every((value,i)=>value!==relayForms[i]),'all deployment relay representations pass actual output protection');
    const n=await evaluate('reports.length');await message({poc_public_keys:{machine:'machine-a'}});await wait(`reports.length>${n}&&reports.at(-1)?.poc_keys`);
    check((await report()).poc_keys.relay_pubkey===publicIdentity(deploymentRelay),'existing public-key action publishes deployment identity');
    check(await evaluate("document.querySelector('#tau-poc-public-keys').textContent.includes('Registering the machine SSH public key with the provider does not enroll the relay. The deployment relay key is in use.') && !document.body.textContent.includes('ask your relay operator to enroll') && !document.body.textContent.includes('enroll the separate relay public key')"),'all deployment-key displays retain qualifications without manual enrollment instructions');
  }
  // Input fields are empty before every DOM/durable evidence scan.
  check(await evaluate("document.querySelector('#tau-provider-key').value===''&&document.querySelector('#tau-poc-key').value===''") ,'both credential inputs empty');
  sinkHistory.push(await snapshotSinks());
  const journalNeedles=[secret,other,inference,Buffer.from(secret).toString('hex'),Buffer.from(secret).toString('base64'),...authForms,...(scenario==='relay-deployment'?relayForms:[])];
  for(const sinks of sinkHistory)for(const value of journalNeedles)check(!sinks.includes(value),'credential absent from DOM input properties reports console errors and worker outputs across reload');
  await evaluate('events=events.filter(e=>!e.fixture_journal_batch)');await message({fixture:{journalNeedles}});
  const journalResult=await wait('events.find(e=>e.fixture_journal_batch)?.fixture_journal_batch',90000);
  check(journalResult.available===true&&journalResult.checked===journalNeedles.length&&journalResult.contains===false,'authenticated durable entries contain no credentials or encoded request material');
  await collectDispatches();if(originCase){check(alternateContacts===allowedAlternateContacts,'wrong origin receives no bound-Purchase traffic');check(dispatches.filter(d=>mutationRoutes.includes(d.method+' '+d.path)).every(d=>d.origin===providerOrigin),'all mutations dispatched to bound origin');originChecks++;}check(!errors.length,'all provider transport and schema checks passed');for(const route of mutationRoutes)check(count(route)===(effects[route]??0)+(replays[route]??0)+(refusals[route]??0),'every raw mutation has one disposition: '+route);
  if(scenario.startsWith('counter-')){check(mutationDispatches()[invoiceRoute]===2,'second application invocation observed, including identical bytes');assert.throws(enforceCounts,/at most one application dispatch/);if(scenario==='counter-identical')check(replays[invoiceRoute]===1&&effects[invoiceRoute]===1,'identical second application invocation rejected before second effect');else check(!replays[invoiceRoute]&&effects[invoiceRoute]===2,'fresh second invocation is an independent accepted effect, never a replay');}else enforceCounts();
  const beforeLock=await report();
  if (localJourney) {
    const totals = {accounts:accountsCreated,purchases:effects[createRoute],invoices:effects[invoiceRoute],paymentMarks};
    assert.deepEqual(totals,{accounts:1,purchases:1,invoices:1,paymentMarks:invoiceExpiryDisplay?0:1});
    assert.equal(count(createRoute), 1, 'one create transmission');
    assert.equal(count(invoiceRoute), 1, 'one invoice transmission');
    assert.equal((await journalMetadata(invoiceExpiryDisplay ? 0 : 1)).providerAccounts, 1, 'one durable provider account');
    console.log(JSON.stringify({providerTotals:totals}));
  }
  await evaluate('events=events.filter(e=>!Object.hasOwn(e,"fixture_provider_custody"))');
  await message({fixture:{providerCustody:'before_lock'}});
  const beforeCustody=await wait("events.find(e=>e.fixture_provider_custody_point==='before_lock')");
  check(typeof beforeCustody.fixture_provider_custody==='boolean','actual pre-Lock holder custody observed');
  if(scenario==='fixed')assert.equal(beforeCustody.fixture_provider_custody,true,'provider key present in the actual holder before Lock');
  await click('#tau-lock');await wait("document.querySelector('#tau-store')?.dataset.state==='locked'");
  check(await evaluate("document.querySelector('#tau-provider-key').value===''") ,'Lock clears entry');
  const endingCustody=await wait("events.find(e=>e.fixture_provider_custody_point==='ending_worker')");
  assert.equal(endingCustody.fixture_provider_custody,false,'ending worker clears actual provider custody before termination');
  await message({fixture:{providerCustody:'locked_worker'}});
  const lockedCustody=await wait("events.find(e=>e.fixture_provider_custody_point==='locked_worker')");
  assert.equal(lockedCustody.fixture_provider_custody,false,'new locked worker has no provider custody');
  const lockedSinks=await snapshotSinks();for(const value of journalNeedles)check(!lockedSinks.includes(value),'credential absent from final locked page and worker outputs');
  if (localJourney) {
    console.log(JSON.stringify({scenario, applicationDispatches:mutationDispatches(),
      createTransmissions:count(createRoute), invoiceTransmissions:count(invoiceRoute), checks:'passed'}));
  } else {
    console.log(JSON.stringify({scenario,rawHttp:counts,applicationDispatches:mutationDispatches(),replayRejections:replays,nonReplayRefusals:refusals,acceptedEffects:effects,distinctAcceptedAuthorizations:used.size,mutationIntents:mutationRoutes.map(route=>({operation:route.includes('/ssh-key')?'registration':route.includes('/renew?')?'initial_invoice':'create',identity:beforeLock.procurement?.identity??null,route,dispatches:mutationDispatches()[route],rawTransmissions:count(route),replayRejections:replays[route]??0,acceptedEffects:effects[route]??0})),traffic:{preflight:Object.entries(counts).filter(([route])=>route.startsWith('OPTIONS ')).reduce((n,[,count])=>n+count,0),reads:Object.entries(counts).filter(([route])=>!route.startsWith('OPTIONS ')&&!mutationRoutes.includes(route)).reduce((n,[,count])=>n+count,0),mutations:mutationRoutes.reduce((n,route)=>n+count(route),0),total:Object.values(counts).reduce((n,count)=>n+count,0)},vm:beforeLock.procurement?.vm_id??null,payment:beforeLock.procurement?.payment?.id??null,phase:beforeLock.procurement?.phase??null,clockEvidence:{providerOffsetSeconds,creationOffsetSeconds},billing:beforeLock.procurement?.billing??null,originEvidence:{fieldPath:originCase,legacyOverride:!originCase,checks:originChecks,bound:beforeLock.procurement?.origin,alternateContacts,allowedAlternateContacts},deadlineMeasurement,transferChecks,missingLimitsRefusals,inheritedCapChecks,signatureEncodingChecks,signatureReloadChecks,cpuAttributeChecks:cpuCase?cpuVariants.length:0,...(scenario==='relay-deployment'?{relayCustody:{representations:relayForms.length,journalNeedles:journalNeedles.length,sinkSnapshots:sinkHistory.length+1,protectedOutputForms:protectedRelayCount}}:{}),providerCustody:{beforeLock:beforeCustody.fixture_provider_custody,endingWorker:endingCustody.fixture_provider_custody,lockedWorker:lockedCustody.fixture_provider_custody},cspPreserved:true,checks:scenario.startsWith('counter-')?'counter detected the deliberate violation':'passed'}));
  }
  await closeBrowser(browser,()=>call('Browser.close'));
} finally {
  for(const timer of fixtureTimers)clearTimeout(timer);
  for (const socket of linkSockets) socket.destroy();
  if (link) await new Promise(resolve => link.close(resolve));
  if (linkExit) await new Promise(resolve => linkExit.close(resolve));
  try {
    if(browser?.exitCode===null && browser.signalCode===null){const exited=once(browser,'exit');browser.kill('SIGTERM');await exited;}
    socket?.close();
    if(fixture)await stopFixture(fixture);
  } finally {
    clearTimeout(watchdog);
    for(const server of [provider,alternateProvider,page,creditServer])if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
}
if(localJourney)requireFixtureExit(fixture);
