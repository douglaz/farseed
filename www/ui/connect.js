// "Connect T3 Code": the last step of a setup, and a card of the server's page. The server asks T3 Code
// for a link with a short code; the person opens it, signs in to their T3 account and approves. The card
// shows only what the server said last. The code gives control of the server, so it lives in this
// module's memory alone, is gone when the vault locks, and is part of no saved record.
import {t3Apps} from './recipes.js';

export const honestWords = [
  'Whoever is signed in to the T3 account you connect controls this server.',
  'The connection goes through T3’s own service, not through Farseed.',
  'You need a free T3 account. T3 lets a free account connect up to three machines.',
];
const link = url => {
  const code = /^https:\/\/accounts\.t3\.codes\/device\?user_code=([A-Za-z0-9-]{4,32})$/.exec(url)?.[1];
  return code && {url, code};
};
const lost = 'No answer came. Check that the server is on, then try again.';
// An approval is taken up within seconds, and T3 Code then calls the server reachable after a while. After this many looks the person decides.
const joinLooks = 4;
const answerIn = 140000;
// A state that stands is asked again this often while on screen: a rollback, or the person
// elsewhere, may have changed it.
const askAgain = 60000;

const joined = server => server.state === 'connected' || server.state === 'linked';
const coming = server => ['joining', 'linked'].includes(server.state) && server.looks < joinLooks;
const settled = server => joined(server) || server.state === 'off';
// An answer lost during the wait, or when asking again, changes nothing on the server or on the card.
const quiet = (server, step) => step === 'read' ? settled(server)
  : step === 'wait' && (server.state === 'linked' || (server.state === 'waiting' && server.until > Date.now()));
// Work, a restart or T3 Code's service may change these too; the person need not press anything.
const stands = server => settled(server) || ['stopped', 'failed'].includes(server.state) || (server.state === 'joining' && !coming(server));

export function createConnect({post, refresh, busy, session, endSession}) {
  const servers = new Map();
  let requests = new Map();
  const of = name => {
    if (!servers.has(name)) servers.set(name, {});
    return servers.get(name);
  };
  const open = name => [...requests.values()].some(item => item.machine === name && item.sent);
  const asked = (name, step) => [...requests.values()].some(item => item.machine === name && (!step || item.step === step));

  // A press during a look or a wait is sent after it; everything else asks only when nothing else does.
  function ask(name, step) {
    if (asked(name, 'link') || asked(name, 'disconnect') || (asked(name) && !['link', 'disconnect'].includes(step))) return;
    requests.set(crypto.randomUUID(), {machine: name, step});
    pump();
  }
  // A server takes one fixed session at a time, and none while a work session is open.
  function pump() {
    for (const [request, item] of requests) {
      if (item.sent || open(item.machine) || busy(item.machine) || session(item.machine)) continue;
      item.sent = Date.now();
      post({connect: {machine: item.machine, step: item.step, request}});
    }
  }

  // No fast looks at a server that does not answer.
  function unanswered(server) {
    Object.assign(server, {heard: Date.now(), unsure: true, looks: coming(server) ? joinLooks : server.looks});
  }

  function receive(data) {
    const item = requests.get(data.request);
    if (!item) return;
    requests.delete(data.request);
    pump();
    const server = of(item.machine);
    const said = data.connection;
    server.heard = Date.now();
    const waiting = said?.state === 'waiting' ? link(said.url) : undefined;
    if (!said || (said.state === 'waiting' && !waiting)) {
      const still = quiet(server, item.step);
      unanswered(server);
      server.error = still ? undefined : typeof data.error === 'string' && data.error.length < 300 ? data.error : lost;
      if (still) server.retry = Date.now() + 5000;
      else if (server.state === 'waiting') Object.assign(server, {state: undefined, link: undefined});
      return refresh();
    }
    Object.assign(server, {
      state: said.state, why: said.why, link: waiting, error: undefined, retry: undefined, leaving: false, unsure: false,
      until: waiting ? Date.now() + said.seconds * 1000 : undefined,
      looks: ['joining', 'linked'].includes(said.state) ? (server.looks ?? 0) + 1 : 0,
    });
    refresh();
  }

  // Waits for the approval of the server on screen as long as there is something to wait for. A
  // question whose answer never came is given up.
  function tick(name) {
    const now = Date.now();
    let changed = false;
    for (const [request, item] of requests) {
      if (!item.sent || Math.abs(now - item.sent) < answerIn) continue;
      requests.delete(request);
      const server = of(item.machine);
      if (!quiet(server, item.step)) server.error = lost;
      unanswered(server);
      changed = true;
    }
    const server = name && servers.get(name);
    if (server && !(now < server.retry) && !session(name) &&
        (server.state === 'waiting' || coming(server))) ask(name, 'wait');
    if (server && stands(server) && !session(name) && Math.abs(now - server.heard) >= askAgain) ask(name, 'read');
    pump();
    if (changed) refresh();
  }

  const add = (parent, tag, text, kind) => {
    const node = document.createElement(tag);
    node.textContent = text;
    if (kind) node.className = kind;
    parent.append(node);
    return node;
  };
  const button = (parent, text, name, press) => {
    const node = add(parent, 'button', text);
    node.type = 'button';
    node.dataset.connect = name;
    node.addEventListener('click', () => { node.disabled = true; press(); });
    return node;
  };
  const outside = (parent, text, url, kind) => {
    const node = add(parent, 'a', text, kind);
    node.href = url;
    node.target = '_blank';
    node.rel = 'noopener noreferrer';
    return node;
  };

  // Draws the card and returns the control that is the next step, or nothing. `unfinished` says why the
  // work session that is open on this server cannot end yet.
  function render(slot, name, unfinished) {
    const server = of(name);
    const live = session(name);
    // What the server says is read once by itself, when nothing else is known.
    if (server.state === undefined && !server.error && !server.read && !live) {
      server.read = true;
      ask(name, 'read');
    }
    const asking = asked(name, 'link') || asked(name, 'disconnect');
    const minutes = server.until ? Math.max(0, Math.ceil((server.until - Date.now()) / 60000)) : undefined;
    const shown = JSON.stringify([name, server.state, server.why, server.link, server.error, server.leaving, server.unsure,
      server.looks >= joinLooks, asking, minutes, live, unfinished]);
    if (slot.dataset.shown !== shown) {
      slot.dataset.shown = shown;
      slot.dataset.state = server.state ?? '';
      slot.replaceChildren();
      draw(slot, name, server, {asking, minutes, live, unfinished});
    }
    return slot.querySelector('[data-connect-next]') ?? undefined;
  }

  function draw(slot, name, server, {asking, minutes, live, unfinished}) {
    const next = node => { node.dataset.connectNext = ''; return node; };
    const connect = text => {
      const node = next(button(slot, text, 'link', () => {
        // A finished work session holds the server. It ends first, and the link is asked for after it.
        if (live) endSession(live);
        ask(name, 'link');
        refresh();
      }));
      node.disabled = Boolean(unfinished);
      if (unfinished) add(slot, 'p', unfinished, 'hint');
      else if (live) add(slot, 'p', 'This ends the finished work session first; the server keeps running.', 'hint');
    };
    add(slot, 'h2', server.state === 'connected' ? 'T3 Code is connected' : server.state === 'linked' ? 'T3 Code is linked to your account' : 'Connect T3 Code');
    if (server.error) add(slot, 'p', server.error, 'step-error').setAttribute('role', 'alert');
    if (asking) {
      add(slot, 'p', asked(name, 'disconnect') ? 'Disconnecting T3 Code on the server…'
        : live ? 'Ending the finished work session…' : 'Asking the server for a link. This can take a minute…').setAttribute('role', 'status');
      return;
    }
    if (joined(server)) {
      add(slot, 'p', server.state === 'connected' ? 'T3 Code on this server says that the devices of a T3 account can reach it.'
        : 'T3 Code on this server does not say now that your devices can reach it. After an approval or a restart that can take some minutes, and it may already work.').setAttribute('role', 'status');
      add(slot, 'p', 'Open T3 Code, sign in with the account you connected, and choose this server. If its list of servers was already open, pull it down to refresh it.');
      if (server.unsure) add(slot, 'p', 'The server did not answer the last check, so this may have changed.', 'hint').setAttribute('role', 'status');
      const ways = add(slot, 'div', '', 'connect-ways');
      t3Apps.forEach(([text, url], index) => {
        const node = outside(ways, text, url, index ? '' : 'button-link');
        if (!index) next(node);
      });
      add(slot, 'p', `${honestWords[0]} If the server stays missing in T3 Code, look which account T3 Code is signed in with. If you connected another one, disconnect it here and connect again.`, 'hint');
      if (server.leaving) {
        add(slot, 'p', 'Your devices can then no longer open this server in T3 Code. Its threads and agents stay on the server, and you can connect it again.');
        button(slot, 'Disconnect', 'disconnect', () => { ask(name, 'disconnect'); refresh(); });
        button(slot, 'Keep it connected', 'keep', () => { server.leaving = false; refresh(); });
      } else button(slot, 'Disconnect T3 Code', 'leave', () => { server.leaving = true; refresh(); });
      return;
    }
    if (server.state === 'waiting' && !minutes) {
      add(slot, 'p', 'The time of this link is over. Asking the server how it ended…').setAttribute('role', 'status');
      return;
    }
    if (server.state === 'waiting') {
      add(slot, 'p', 'Open the T3 page, sign in to your T3 account, and approve the request there. If that page shows or asks for a code, it is this one:');
      const code = add(slot, 'output', server.link.code, 'connect-code');
      code.setAttribute('aria-label', 'Code');
      next(outside(slot, 'Open the T3 page', server.link.url, 'button-link')).dataset.connect = 'open';
      add(slot, 'p', `The link works for about ${minutes} more minute${minutes === 1 ? '' : 's'}. Come back here afterwards: Farseed notices the approval by itself.`).setAttribute('role', 'status');
      add(slot, 'p', `Approve only a request that you opened from here yourself, and give the code to nobody. ${honestWords[0]}`, 'hint');
      return;
    }
    if (server.state === 'joining') {
      add(slot, 'p', server.looks >= joinLooks
        ? 'You approved it, but T3 Code does not say yet that it is connected. Its service may need a few more minutes.'
        : 'Approved. T3 Code connects to its service…').setAttribute('role', 'status');
      if (server.looks >= joinLooks) {
        next(button(slot, 'Check again', 'again', () => { server.looks = 0; ask(name, 'wait'); refresh(); }));
        button(slot, 'Get a new link', 'link', () => { ask(name, 'link'); refresh(); });
      }
      return;
    }
    if (server.state === 'missing' || server.state === 'stopped') {
      add(slot, 'p', server.state === 'missing' ? 'T3 Code is not set up on this server as a service of Farseed.'
        : 'T3 Code does not run on this server. Use “Fix a problem”, or start the standard setup again with T3 Code.');
      next(button(slot, 'Check again', 'again', () => { ask(name, 'read'); refresh(); }));
      return;
    }
    if (server.state === 'open') add(slot, 'p', 'T3 Code runs here from a service file that Farseed did not write, and that file does not keep it on this server alone. Once connected, other computers on the network could reach it. Set T3CODE_HOST=127.0.0.1 in that file, start the service again, then try again.', 'step-error').setAttribute('role', 'alert');
    if (server.state === 'failed') add(slot, 'p', 'T3 Code on the server did not do this. Try again in a minute.', 'step-error').setAttribute('role', 'alert');
    if (server.state === 'off' && server.why) add(slot, 'p', {
      expired: 'The last link was not used in time. Get a new one below.',
      denied: 'The last link was declined on the T3 page, so nothing was connected.',
    }[server.why] ?? 'The last link did not work, so nothing was connected.').setAttribute('role', 'status');
    add(slot, 'p', 'T3 Code is how you talk to the agents on this server, from your phone or a computer. No port is opened for it.');
    const words = add(slot, 'ul', '');
    for (const line of honestWords) add(words, 'li', line);
    connect(server.why ? 'Get a new link' : 'Connect T3 Code');
  }

  return {
    render, receive, tick, pump, open,
    connected: name => servers.get(name)?.state === 'connected',
    // A new worker answers none of the earlier requests; the server is asked how it stands.
    workerChanged() {
      requests = new Map();
      for (const server of servers.values()) server.read = false;
    },
    clear() { requests = new Map(); servers.clear(); },
  };
}
