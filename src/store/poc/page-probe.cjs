// Render the real page functions with the encrypted-replay fixture's report.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {performance} = require('node:perf_hooks');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
class Element {
  constructor(tag) { this.tag = tag; this.dataset = {}; this.children = []; this.listeners = {}; this.textContent = ''; this.attributes = []; }
  append(...children) {
    for (let child of children) {
      if (typeof child === 'string') child = Object.assign(new Element('#text'), {textContent: child});
      child.remove();
      child.parentElement = this;
      this.children.push(child);
    }
  }
  replaceChildren(...children) { for (const child of [...this.children]) child.remove(); this.append(...children); }
  remove() {
    if (this.parentElement) this.parentElement.children = this.parentElement.children.filter(child => child !== this);
    this.parentElement = null;
  }
  setAttribute(name, value) { this.attributes = this.attributes.filter(a => a.name !== name); this.attributes.push({name, value}); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  matches(selector) {
    if (/^[a-z]+$/.test(selector)) return this.tag === selector;
    const attribute = selector.match(/^\[([a-z-]+)(?:="([^"]*)")?\]$/);
    assert(attribute, `Unsupported fixture selector: ${selector}`);
    const [, name, expected] = attribute;
    const value = name.startsWith('data-') ? this.dataset[name.slice(5).replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())]
      : name === 'id' ? this.id : this.attributes.find(a => a.name === name)?.value;
    return value !== undefined && (expected === undefined || value === expected);
  }
  querySelectorAll(selector) { return this.children.flatMap(all).filter(node => selector.split(',').some(part => node.matches(part.trim()))); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  closest(selector) { return selector.split(',').some(part => this.matches(part.trim())) ? this : this.parentElement?.closest(selector) ?? null; }
  after() {}
  before() {}
}
const all = element => [element, ...element.children.flatMap(all)];
const elements = new Map();
const document = {
  body: new Element('body'),
  documentElement: new Element('html'),
  addEventListener() {},
  getElementById(id) {
    if (!elements.has(id)) {
      const element = new Element(id.endsWith('-fold') ? 'details' : 'section');
      element.id = id;
      if (id.endsWith('-fold')) element.append(new Element('summary'));
      if (id === 'm2-progress') element.append(new Element('li'));
      elements.set(id, element);
    }
    return elements.get(id);
  },
  createElement: tag => new Element(tag),
  querySelector: selector => document.querySelectorAll(selector)[0] ?? null,
  querySelectorAll: selector => [...new Set([...elements.values()].flatMap(all))].filter(node => selector.split(',').some(part => node.matches(part.trim()))),
};
const source = fs.readFileSync('www/boot.js', 'utf8');
const prefix = source.slice(0, source.indexOf('\nlet worker;'));
const messages = [];
const context = { document, payload, messages, AbortController, URL, TextEncoder, performance,
  addEventListener() {},
  Worker: class { postMessage(value) { messages.push(value); } },
  // This fixture calls the individual renderers. Browser tests exercise mutation delivery.
  MutationObserver: class { observe() {} },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  location: {href:'https://page.example/path/index.html',origin:'https://page.example'},
  fetch: async () => ({ok:false}), setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0,
};
vm.createContext(context);
(async () => {
const page = new vm.SourceTextModule(`${prefix}\nconst worker = firstWorker; renderSetup(payload); renderTasks(payload); export {renderSetup};`, {
  context,
  initializeImportMeta(meta) { meta.url = 'https://page.example/path/boot.js'; },
});
const uiModules = new Map([
  ['./ui/pairing.js', 'www/ui/pairing.js'],
  ['./ui/workspace.js', 'www/ui/workspace.js'],
  ['./ui/provider.js', 'www/ui/provider.js'],
  ['./rented.js', 'www/ui/rented.js'],
  ['./ui/recipes.js', 'www/ui/recipes.js'],
  ['./ui/voice.js', 'www/ui/voice.js'],
  ['./ui/diagnostics.js', 'www/ui/diagnostics.js'],
  ['./diagnostics.js', 'www/ui/diagnostics.js'],
  ['./goals.js', 'www/ui/goals.js'],
  ['./pairing.js', 'www/ui/pairing.js'],
  ['./recipes.js', 'www/ui/recipes.js'],
  ['./connect.js', 'www/ui/connect.js'],
]);
await page.link(specifier => {
  const path = uiModules.get(specifier);
  assert(path, 'Unexpected page import');
  return new vm.SourceTextModule(fs.readFileSync(path, 'utf8'), {context});
});
await page.evaluate();
if (payload.renewalProbe) {
  const tasks = all(elements.get('tau-tasks'));
  assert(tasks.some(element => element.textContent === payload.expectedSentence));
  const resume = tasks.filter(element => element.tag === 'button' && element.textContent === 'Resume');
  assert.equal(resume.length, payload.tasks[0].status === 'complete' ? 0 : 1);
  if (resume.length) {
    assert.equal(resume[0].disabled, false);
    resume[0].listeners.click();
    assert.equal(messages[0].task.id, payload.tasks[0].id);
    assert.equal(messages[0].task.action, 'resume');
  }
  return;
}
const setup = all(elements.get('tau-setup'));
const taskSetup = all(elements.get('tau-task-setup'));
const tasks = all(elements.get('tau-tasks'));
assert.equal(setup.filter(e => e.dataset.goalAccept).length, 0);
assert.equal(taskSetup.filter(e => e.dataset.goalAccept).length, 0);
assert(taskSetup.some(e => e.textContent.includes(`See the task card for the goal and progress.`)));
const resume = tasks.filter(e => e.tag === 'button' && e.textContent === 'Resume');
assert.equal(resume.length, 1);
resume[0].listeners.click();
assert.equal(messages.length, 1);
assert.equal(messages[0].task.id, payload.tasks[0].id);
assert.equal(messages[0].task.action, 'resume');
// An independently entered new goal on a fresh session still has its explicit start card.
page.namespace.renderSetup({...payload, tasks: []});
assert.equal(all(elements.get('tau-setup')).filter(e => e.dataset.goalAccept).length, 0);
assert.equal(all(elements.get('tau-task-setup')).filter(e => e.dataset.goalAccept).length, 0);
assert.equal(all(elements.get('tau-task-setup')).filter(e => e.dataset.startAcceptedGoal).length, 1);
assert(all(elements.get('tau-task-setup')).some(e => e.tag === 'button' && e.textContent === 'Start session'));
})().catch(error => { console.error(error); process.exitCode = 1; });
