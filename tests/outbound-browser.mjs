// Run in a fresh worker. Observe calls at the browser boundary without an external connection.
export async function outboundCases(api, init, name) {
  const local = 'https://127.0.0.1:4443';
  const nonlocal = 'https://service.example.invalid';
  const blocked = name === 'outbound-nonlocal';
  const configured = name !== 'outbound-unconfigured';
  const origin = blocked ? nonlocal : local;
  const check = (ok, message) => { if (!ok) throw Error(message); };
  const encode = text => new TextEncoder().encode(text);
  const checks = [], failures = [], fetches = [], sockets = [];
  const refusal = 'Test build refused a non-local network address.';
  const stage = outboundStage => postMessage({outboundStage});
  const observe = async (site, expected, action, reportReason) => {
    stage(site);
    const before = fetches.length;
    const report = JSON.parse(await action());
    const observed = fetches.slice(before);
    const attempted = observed.includes(expected);
    if ((!blocked && attempted) || (blocked && !observed.length &&
      (!reportReason || JSON.stringify(report).includes(reportReason)))) checks.push(site);
    else failures.push(`${site}: expected ${blocked ? 'refusal' : expected}, observed ${JSON.stringify(observed)} (${report.error ?? report.credit_error ?? report.refused ?? report.pause ?? 'no error'})`);
  };

  await init();
  api.task_presence(true, true);
  check(await api.deployment_configure(configured ? origin : undefined, new Uint8Array(), '{}'), 'fixture settings accepted');
  check(await api.test_inference_origin(local), 'set harness inference fixture origin');
  api.test_credit_origin(local);
  await api.open();
  const created = JSON.parse(await api.create(encode('outbound browser fixture passphrase')));
  check(created.state === 'unlocked', 'fixture store created');
  await api.seed_backup_answer();
  await api.seed_backup_skip();

  // The issuer overrides already block non-local input. Change the URL of the
  // constructed request to exercise the later dispatch check independently.
  const NativeRequest = globalThis.Request;
  globalThis.Request = class extends NativeRequest {
    constructor(input, options) {
      const useNonlocal = blocked && typeof input === 'string' &&
        (input === local + '/accounts/create' || (input === local + '/' && options?.method === 'OPTIONS'));
      super(useNonlocal ? nonlocal + input.slice(local.length) : input, options);
    }
  };
  globalThis.fetch = async request => {
    fetches.push(request.url);
    if (request.method === 'OPTIONS') throw Error('stop after observing the harness probe');
    if (request.url.endsWith('/document')) return new Response('Fixture goal document.');
    if (request.url.endsWith('/v1/chat/completions')) return Response.json({choices:[{
      finish_reason:'tool_calls', message:{role:'assistant', content:null, tool_calls:[{
        id:'fixture-exec', type:'function', function:{name:'exec', arguments:'{"machine":"outbound-fixture","command":"true"}'},
      }]},
    }]});
    return new Response('{}', { status: 503 });
  };
  globalThis.WebSocket = function (url) {
    sockets.push(url);
    throw Error('stop after observing the relay socket');
  };

  if (!configured) {
    const report = JSON.parse(await api.provider_request(JSON.stringify({action:'catalogue'})));
    check(report.error?.includes('deployment defaults') && !report.provider_configuration?.recorded && !fetches.length,
      'a store without deployment settings builds no provider request');
    return {checks: ['provider request without deployment settings']};
  }

  await observe('provider fetch', origin + '/api/v1/vm/templates',
    () => api.provider_request(JSON.stringify({action:'catalogue'})), refusal);
  await observe('credit fetch', origin + '/accounts/create',
    () => api.credit_request(JSON.stringify({action:'invoice', amount:1000})), refusal);

  const machine = 'outbound-fixture';
  const relay = blocked ? 'wss://relay.example.invalid/' : 'wss://127.0.0.1:4450/';
  const target = {machine, relay, profile:'v1', host:'192.0.2.1', port:22, user:'arch', elevation:'none',
    pin:'SHA256:' + btoa(String.fromCharCode(...new Uint8Array(32).fill(7))).replace(/=+$/, '')};
  const enrollment = JSON.parse(await api.poc_enroll(JSON.stringify({target, approve_existing:true, class_answer:'no', approve_maintained_access:true})));
  check(!enrollment.error, 'stored relay target admitted: ' + enrollment.error);
  const endpoint = origin + '/v1/chat/completions';
  const config = JSON.parse(await api.poc_configure(endpoint, 'fixture', encode('outbound-fixture-chat-key'), '[]'));
  check(!config.error, 'chat configuration recorded: ' + config.error);
  const bound = JSON.parse(await api.poc_bind(machine));
  check(!bound.error, 'machine bound: ' + bound.error);
  const session = bound.sessions.find(s => s.bound_set.includes(machine)).identity;
  check(await api.test_inference_account(encode('outbound-fixture-account')), 'harness account configured');
  await observe('harness inference fetch', origin + '/',
    () => api.inference_request(JSON.stringify({machine, messages:[{role:'user', content:'Inspect fixture'}]})));
  const document = origin + '/document';
  await observe('goal document fetch', document,
    () => api.goal_request(JSON.stringify({session, text:'Inspect fixture', document_source:document})), refusal);

  stage('relay declaration');
  const accepted = JSON.parse(await api.poc_accept(JSON.stringify({session})));
  check(!accepted.error, 'accepted goal for relay test: ' + accepted.error);
  const proposal = {kind:'declaration', machine, declaration:{version:2,
    listeners:{inbound:[{proto:'tcp',port:22,from:'any'}],outbound:[]}, services:[],
    key_material:{spendable:false,permitted:[]}, required:[], drift_checks:[], default_credentials:'none'}};
  const offered = JSON.parse(await api.poc_propose_requirements(JSON.stringify({session, proposal})));
  const candidate = offered.sessions.find(s => s.identity === session).pending_requirements?.candidate;
  check(candidate, 'relay declaration proposed: ' + offered.error);
  const approved = JSON.parse(await api.requirements_answer(JSON.stringify({session, machine, candidate, decision:'approve'})));
  check(!approved.error, 'relay declaration approved: ' + approved.error);
  stage('stored relay WebSocket');
  const outcome = JSON.parse(await api.test_poc_transport(machine, false, ''));
  if (blocked ? !sockets.length && JSON.stringify(outcome).includes(refusal) :
    sockets.length === 1 && sockets[0] === relay + 'v1/tcp/192.0.2.1/22') checks.push('stored relay WebSocket');
  else failures.push(`stored relay WebSocket: expected ${blocked ? 'refusal' : 'contact'}, observed ${JSON.stringify(sockets)} (${JSON.stringify(outcome)})`);
  await observe('chat fetch', endpoint, () => api.test_poc_next('Inspect fixture', machine, '[]'), refusal);
  check(!failures.length, failures.join('\n'));
  return {checks};
}
