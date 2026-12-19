// Saves the fixture's machine-a straight through the page's worker. These cases study what happens
// after a server is saved, and their fixture learns the saved keys before it trusts them, so the
// connect screen's sign-in test, which comes before saving, has nothing to sign in to yet.
export const enrollFixture = (invoke, info) => invoke(({relay, port, pin}) => fixtureWorkers.at(-1).postMessage({poc_enroll: {
  target: {machine: 'machine-a', relay, profile: 'v1', host: '127.0.0.1', port: Number(port), user: 'tracer', elevation: 'none', pin},
  approve_existing: true, class_answer: 'no', approve_maintained_access: true,
}}), info);
