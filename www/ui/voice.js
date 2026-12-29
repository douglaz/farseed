// The AI gate and the conversation. Until an AI is active the gate is one card with two ways to
// pay for it; afterwards the AI asks the questions. Turns go to the worker, which alone holds the
// key; a reply can only offer one of the app's own cards, which acts after a tap.

const byId = name => document.getElementById(name);
const voiceTau = name => byId('tau-' + name);

export const languages = ['en', 'pt', 'es'];

const copy = {
  en: {
    html: 'en', title: 'Turn on an AI',
    intro: 'An AI asks the questions and does the work you describe, once you approve it. Renting, connecting a server, health checks and the standard setup also work without one. Nothing is charged without your tap.',
    credit: 'Prepaid AI credit (recommended)',
    creditNote: price => `You pay ${price} once by Lightning, and that credit pays for the AI. No signup, card or key.`,
    creditNoteNoPrice: 'You pay once by Lightning, and that credit pays for the AI; the invoice shows the price. No signup, card or key.',
    own: 'Use my own AI',
    ownNote: 'Your own key or local model, at an https:// address. You pay your provider directly.',
    whoPays: 'Who pays: you, through the credit you buy here or through your own AI provider. The app itself is free.',
    haveServer: 'I already have a server', without: 'Continue without AI', typed: 'Step-by-step screens', listen: 'Listen', language: 'Language',
    loadingVoice: 'Preparing the voice…', voiceFailed: 'Voice is unavailable. The text on screen has everything you need.',
    chatTitle: 'Your AI', send: 'Send', message: 'Your message', speak: 'Speak', stop: 'Stop', review: 'Review', notNow: 'Not now',
    viaCredit: 'Using your prepaid AI credit.', viaOwn: 'Using your own AI.',
    thinking: 'The AI is answering…', busy: 'The previous answer is still on its way.', tooLong: 'That message is too long. Shorten it and try again.',
    creditGone: 'Your AI credit ran out. Add credit or use your own AI to continue; the conversation is kept.',
    aiDown: 'Your AI isn’t answering. Check it, or choose another way in; the conversation is kept.',
    connecting: 'Turning on the AI…', checkingCredit: 'Checking your AI credit…',
    ownFailed: 'Your AI isn’t answering. Check the address, the model and that the service allows this page (CORS).',
    ownRefused: 'Your AI answered but refused the request. Check the key and that it may use this model.',
    aiRefused: 'Your AI refused the request. Check its key, or choose another way in; the conversation is kept.',
    withheld: 'That reply was withheld because it contained protected material. Ask again in other words.',
    malformed: 'The AI sent a reply this page can’t use. Try again.',
    secretTitle: 'That looked like a secret',
    secretText: 'It was cleared and not sent to the AI. Keys and tokens go only in the protected field.',
    secretOpen: 'Open the protected field',
    listening: 'Listening… tap again to finish.', transcribing: 'Preparing your message…', micFailed: 'The microphone is unavailable. You can type instead.',
    actions: {
      add_credit: 'Add AI credit', rent_server: 'Choose a new server', pair_server: 'Connect a server you have',
      check_health: 'See your servers’ health', open_server: 'Open a saved server', install_tools: 'Choose the tools to install',
      enter_secret: 'Enter it in the protected field', remove_server: 'Remove a server from the list',
    },
    proposalNote: 'Nothing happens until you tap and confirm on the next screen.',
  },
  pt: {
    html: 'pt-BR', title: 'Ative uma IA',
    intro: 'Uma IA faz as perguntas e executa o trabalho que você descreve, depois da sua aprovação. Alugar, conectar um servidor, verificar a saúde e a configuração padrão também funcionam sem ela. Nada é cobrado sem o seu toque.',
    credit: 'Crédito de IA pré-pago (recomendado)',
    creditNote: price => `Você paga ${price} uma vez por Lightning, e esse crédito paga a IA. Sem cadastro, cartão ou chave.`,
    creditNoteNoPrice: 'Você paga uma vez por Lightning, e esse crédito paga a IA; a fatura mostra o preço. Sem cadastro, cartão ou chave.',
    own: 'Usar minha própria IA',
    ownNote: 'Sua própria chave ou modelo local, num endereço https://. Você paga direto ao seu provedor.',
    whoPays: 'Quem paga: você, pelo crédito que compra aqui ou pelo seu próprio provedor de IA. O aplicativo em si é gratuito.',
    haveServer: 'Já tenho um servidor', without: 'Continuar sem IA', typed: 'Telas passo a passo', listen: 'Ouvir', language: 'Idioma',
    loadingVoice: 'Preparando a voz…', voiceFailed: 'A voz ficou indisponível. O texto na tela tem tudo o que você precisa.',
    chatTitle: 'Sua IA', send: 'Enviar', message: 'Sua mensagem', speak: 'Falar', stop: 'Parar', review: 'Revisar', notNow: 'Agora não',
    viaCredit: 'Usando seu crédito de IA pré-pago.', viaOwn: 'Usando sua própria IA.',
    thinking: 'A IA está respondendo…', busy: 'A resposta anterior ainda está chegando.', tooLong: 'A mensagem ficou longa demais. Encurte e tente de novo.',
    creditGone: 'Seu crédito de IA acabou. Adicione crédito ou use sua própria IA para continuar; a conversa fica guardada.',
    aiDown: 'Sua IA não está respondendo. Confira, ou escolha outro caminho; a conversa fica guardada.',
    connecting: 'Ativando a IA…', checkingCredit: 'Conferindo seu crédito de IA…',
    ownFailed: 'Sua IA não está respondendo. Confira o endereço, o modelo e se o serviço permite esta página (CORS).',
    ownRefused: 'Sua IA respondeu, mas recusou o pedido. Confira a chave e se ela pode usar este modelo.',
    aiRefused: 'Sua IA recusou o pedido. Confira a chave, ou escolha outro caminho; a conversa fica guardada.',
    withheld: 'Essa resposta foi retida porque continha material protegido. Pergunte de outro jeito.',
    malformed: 'A IA mandou uma resposta que esta página não consegue usar. Tente de novo.',
    secretTitle: 'Isso parecia um segredo',
    secretText: 'Foi apagado e não foi enviado à IA. Chaves e tokens vão só no campo protegido.',
    secretOpen: 'Abrir o campo protegido',
    listening: 'Ouvindo… toque de novo para terminar.', transcribing: 'Preparando sua mensagem…', micFailed: 'O microfone está indisponível. Você pode digitar.',
    actions: {
      add_credit: 'Adicionar crédito de IA', rent_server: 'Escolher um servidor novo', pair_server: 'Conectar um servidor que você tem',
      check_health: 'Ver a saúde dos seus servidores', open_server: 'Abrir um servidor salvo', install_tools: 'Escolher as ferramentas',
      enter_secret: 'Digitar no campo protegido', remove_server: 'Tirar um servidor da lista',
    },
    proposalNote: 'Nada acontece até você tocar e confirmar na próxima tela.',
  },
  es: {
    html: 'es', title: 'Activa una IA',
    intro: 'Una IA hace las preguntas y realiza el trabajo que describes, después de tu aprobación. Alquilar, conectar un servidor, comprobar la salud y la configuración estándar también funcionan sin ella. Nada se cobra sin tu toque.',
    credit: 'Crédito de IA prepago (recomendado)',
    creditNote: price => `Pagas ${price} una vez por Lightning, y ese crédito paga la IA. Sin registro, tarjeta ni clave.`,
    creditNoteNoPrice: 'Pagas una vez por Lightning, y ese crédito paga la IA; la factura muestra el precio. Sin registro, tarjeta ni clave.',
    own: 'Usar mi propia IA',
    ownNote: 'Tu propia clave o modelo local, en una dirección https://. Pagas directo a tu proveedor.',
    whoPays: 'Quién paga: tú, con el crédito que compras aquí o con tu propio proveedor de IA. La aplicación en sí es gratuita.',
    haveServer: 'Ya tengo un servidor', without: 'Continuar sin IA', typed: 'Pantallas paso a paso', listen: 'Escuchar', language: 'Idioma',
    loadingVoice: 'Preparando la voz…', voiceFailed: 'La voz no está disponible. El texto en pantalla tiene todo lo que necesitas.',
    chatTitle: 'Tu IA', send: 'Enviar', message: 'Tu mensaje', speak: 'Hablar', stop: 'Parar', review: 'Revisar', notNow: 'Ahora no',
    viaCredit: 'Usando tu crédito de IA prepago.', viaOwn: 'Usando tu propia IA.',
    thinking: 'La IA está respondiendo…', busy: 'La respuesta anterior todavía está llegando.', tooLong: 'El mensaje es demasiado largo. Acórtalo y vuelve a intentarlo.',
    creditGone: 'Tu crédito de IA se acabó. Agrega crédito o usa tu propia IA para continuar; la conversación se guarda.',
    aiDown: 'Tu IA no responde. Revísala o elige otro camino; la conversación se guarda.',
    connecting: 'Activando la IA…', checkingCredit: 'Revisando tu crédito de IA…',
    ownFailed: 'Tu IA no responde. Revisa la dirección, el modelo y que el servicio permita esta página (CORS).',
    ownRefused: 'Tu IA respondió, pero rechazó la solicitud. Revisa la clave y que pueda usar este modelo.',
    aiRefused: 'Tu IA rechazó la solicitud. Revisa su clave o elige otro camino; la conversación se guarda.',
    withheld: 'Esa respuesta se retuvo porque contenía material protegido. Pregunta de otra forma.',
    malformed: 'La IA envió una respuesta que esta página no puede usar. Inténtalo de nuevo.',
    secretTitle: 'Eso parecía un secreto',
    secretText: 'Se borró y no se envió a la IA. Las claves y tokens van solo en el campo protegido.',
    secretOpen: 'Abrir el campo protegido',
    listening: 'Escuchando… toca de nuevo para terminar.', transcribing: 'Preparando tu mensaje…', micFailed: 'El micrófono no está disponible. Puedes escribir.',
    actions: {
      add_credit: 'Agregar crédito de IA', rent_server: 'Elegir un servidor nuevo', pair_server: 'Conectar un servidor que tienes',
      check_health: 'Ver la salud de tus servidores', open_server: 'Abrir un servidor guardado', install_tools: 'Elegir las herramientas',
      enter_secret: 'Escribirlo en el campo protegido', remove_server: 'Quitar un servidor de la lista',
    },
    proposalNote: 'No pasa nada hasta que toques y confirmes en la siguiente pantalla.',
  },
};

export const words = lang => copy[lang] ?? copy.en;

const fold = text => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
const secretWords = 'password|passphrase|senha|contrasena|clave|chave|token|api key|apikey|secret|segredo|secreto|seed phrase|recovery phrase|frase de recuperacao';

// Text that looks like a secret: a passphrase, key, token, recovery words or a pairing or access
// code. The worker applies the same rule; here it keeps such text out of the transcript too.
export function secretShaped(text, wordlist = []) {
  const folded = fold(text);
  if (/farseed-(?:pair|access)-v1/.test(folded)) return true;
  if (/(?:^|[\s"'`,;()[\]{}<>])(?:sk[-_][\w-]{8,}|xox[bp]-[\w-]{8,}|glpat-[\w-]{12,}|github_pat_\w{12,}|gh[pousr]_\w{16,}|nsec1\w{40,}|tskey-[\w-]{10,}|AKIA[0-9A-Z]{16}|eyJ[\w-]+\.[\w-]+\.[\w-]{4,})/i.test(text)) return true;
  if (text.split(/[\s"'`,;()[\]{}<>]+/).some(word => {
    const w = word.replace(/[.!?]+$/, '');
    return w.length >= 32 && /^[\w\-+/=]+$/.test(w) && /\d/.test(w) && /[a-z]/i.test(w);
  })) return true;
  if (/(?:^|\s)bearer\s+\S/.test(folded)) return true;
  if (new RegExp(`(?:^|\\s)(?:${secretWords})\\s*[:=]\\s*\\S`).test(folded)) return true;
  if (new RegExp(`(?:^|\\s)(?:${secretWords})\\s+(?:is|e|es|eh|equals|=|:)\\s+\\S`).test(folded)) return true;
  if (new RegExp(`(?:^|\\s)(?:my|minha|meu|mi|mis|our)\\s+(?:${secretWords})\\s+\\S`).test(folded)) return true;
  if (wordlist.length) {
    let run = 0;
    for (const word of folded.split(/[^a-z]+/).filter(Boolean)) {
      run = wordlist.includes(word) ? run + 1 : 0;
      if (run >= 8) return true;
    }
  }
  return false;
}

// Gate price: the credit amount the invoice will actually ask for, in sats, with a dollar estimate.
export function gatePrice(sats, usdPerSat, lang) {
  const locale = words(lang).html;
  const amount = new Intl.NumberFormat(locale).format(sats);
  const usd = usdPerSat ?? 1 / 2000;
  const dollars = new Intl.NumberFormat(locale, {style: 'currency', currency: 'USD'}).format(sats * usd);
  return `${amount} sats (about ${dollars})`.replace('about', {en: 'about', pt: 'cerca de', es: 'unos'}[lang] ?? 'about');
}

// The same bounds are enforced by the worker in conversation.rs.
const HISTORY = 24;
const HISTORY_BYTES = 24 * 1024;
const TURN_BYTES = 1400;
const encoder = new TextEncoder();

export function createConversation({post, workspace, defaults, creditUsdPerSat}) {
  let lang = 'en';
  try {
    const saved = localStorage.getItem('farseed-language');
    lang = languages.includes(saved) ? saved : languages.find(code => navigator.language?.toLowerCase().startsWith(code)) ?? 'en';
  } catch { /* Storage is unavailable. */ }
  let report = {};
  // The transcript lives in page memory only: never the journal. Lock clears it.
  let transcript = [];
  // Where the request behind the next opened card begins: the user's lines since the last one.
  let requestFrom = 0;
  let pendingTurn = null;
  let active = null;          // 'credit' | 'own' once a turn has answered
  let activating = null;      // 'credit' | 'own' while the connection test runs
  let creditAsked = false;
  let ownAsked = false;
  let lostReason = '';
  let proposal = null;
  let unlockedBefore = false;
  let voice = null;
  let voiceLoading = null;
  let voiceGeneration = 0;
  // A microphone start in progress, from the tap until it records or fails. Cancelling clears it.
  let micStart = null;
  // The latest Listen, until something stops it.
  let listening = null;
  // Who wrote the message under the chat, when it is one that goes by itself: 'voice', 'mic' or ''.
  let statusOwner = '';

  const t = () => words(lang);
  // Store reports arrive while the page renders: screen changes wait for that render to finish.
  const navigate = next => queueMicrotask(() => workspace.go(next));
  const text = byId('v1-text');

  function setLanguage(next) {
    if (!languages.includes(next)) return;
    lang = next;
    try { localStorage.setItem('farseed-language', lang); } catch { /* Storage is unavailable. */ }
    voice?.setLanguage?.(lang);
    render();
  }

  function renderGate() {
    const w = t();
    const gate = byId('v1-gate');
    gate.lang = w.html;
    byId('ai-gate-title').textContent = w.title;
    byId('v1-gate-intro').textContent = w.intro;
    byId('v1-choose-credit').textContent = w.credit;
    const sats = Number(voiceTau('credit-amount').value);
    // Without a valid credit amount there is no figure to show: the invoice states the price.
    const priced = Number.isFinite(sats) && sats > 0;
    byId('v1-credit-note').textContent = priced ? w.creditNote(gatePrice(sats, creditUsdPerSat(report.credit), lang)) : w.creditNoteNoPrice;
    byId('v1-gate-price').value = priced ? String(sats) : '';
    byId('v1-choose-own').textContent = w.own;
    byId('v1-own-note').textContent = w.ownNote;
    byId('v1-who-pays').textContent = w.whoPays;
    byId('v1-have-server').textContent = w.haveServer;
    byId('v1-typed').textContent = w.without;
    byId('v1-listen').textContent = w.listen;
    byId('v1-language-text').textContent = w.language;
    byId('v1-language').value = lang;
    byId('v1-gate-status').textContent = lostReason;
  }

  function renderChat() {
    const w = t();
    byId('v1-chat').lang = w.html;
    byId('ai-chat-title').textContent = w.chatTitle;
    byId('v1-chat-source').textContent = active === 'credit' ? w.viaCredit : active === 'own' ? w.viaOwn : '';
    byId('v1-text-label').textContent = w.message;
    byId('v1-send').textContent = w.send;
    byId('v1-mic').textContent = micStart || voice?.recording ? w.stop : w.speak;
    byId('v1-speak').textContent = w.listen;
    byId('v1-chat-typed').textContent = w.typed;
    const list = byId('v1-transcript');
    const shown = list.children.length;
    if (shown > transcript.length) list.replaceChildren();
    for (const message of transcript.slice(list.children.length)) {
      const item = document.createElement('li');
      item.className = message.role;
      item.textContent = message.text;
      list.append(item);
    }
    const card = byId('v1-proposal');
    card.hidden = !proposal;
    if (proposal) {
      byId('v1-proposal-title').textContent = w.actions[proposal.action] ?? proposal.action;
      const detail = [proposal.payload?.region, proposal.payload?.image, proposal.payload?.plan, proposal.payload?.machine,
        proposal.payload?.tools?.join(', ')].filter(Boolean).join(' · ');
      byId('v1-proposal-detail').textContent = [detail, w.proposalNote].filter(Boolean).join(' — ');
      byId('v1-proposal-open').textContent = w.review;
      byId('v1-proposal-dismiss').textContent = w.notNow;
    }
    byId('v1-masked-title').textContent = w.secretTitle;
    byId('v1-masked-text').textContent = w.secretText;
    byId('v1-masked-open').textContent = w.secretOpen;
  }

  function render() {
    if ((micStart || voice?.recording) && workspace.view() !== 'ai-chat') stopMic();
    renderGate();
    renderChat();
  }

  const status = (message, owner = '') => { byId('v1-chat-status').textContent = message; statusOwner = owner; };
  // Each part removes only its own message, never a newer one.
  const clearStatus = owner => { if (statusOwner === owner) status(''); };

  function turnRequest(textValue) {
    const history = [];
    let bytes = 0;
    for (const message of transcript.slice(-HISTORY).reverse()) {
      bytes += encoder.encode(message.text).length;
      if (bytes > HISTORY_BYTES) break;
      history.push(message);
    }
    history.reverse();
    return {lang, history, servers: (report.poc_targets ?? []).length, ...(textValue === undefined ? {} : {text: textValue})};
  }

  function send(textValue) {
    const request = crypto.randomUUID();
    pendingTurn = {request, text: textValue};
    post({conversation: {request, turn: turnRequest(textValue)}});
    status(t().thinking);
  }

  // The first turn after an AI is turned on doubles as its connection test.
  function activate(source) {
    activating = source;
    status(t().connecting);
    const unanswered = transcript.at(-1)?.role === 'user' ? transcript.pop().text : undefined;
    send(unanswered);
  }

  // A first reply changes the screen only where the person waits for it.
  const awaited = () => ['ai-gate', 'ai-own', 'ai-chat'].includes(workspace.view()) || (workspace.view() === 'ai-credit' && workspace.gateFlow() === 'credit');

  function lose(reason) {
    const waiting = awaited();
    active = null;
    activating = null;
    creditAsked = ownAsked = false;
    lostReason = reason === 'exhausted' ? t().creditGone : reason === 'refused' ? t().aiRefused : t().aiDown;
    stopSpeech();
    stopMic();
    workspace.setGateFlow(null);
    if (waiting) navigate('ai-gate');
    else render();
  }

  function receive(message) {
    if (!pendingTurn || message.request !== pendingTurn.request) return;
    const turn = pendingTurn;
    pendingTurn = null;
    const w = t();
    if (message.ok) {
      const wasActivating = activating;
      active = message.source;
      activating = null;
      lostReason = '';
      if (turn.text !== undefined) transcript.push({role: 'user', text: turn.text});
      transcript.push({role: 'assistant', text: message.ok.speak});
      proposal = message.ok.proposed_action ? {action: message.ok.proposed_action, payload: message.ok.card_payload} : null;
      status('');
      if (wasActivating) {
        const waiting = awaited();
        workspace.setGateFlow(null);
        // Turned on for an install the person already chose: the install goes on.
        if (waiting && !workspace.continueAfterAi()) navigate('ai-chat');
      }
      render();
      return;
    }
    // A turn that did not answer stays the last user line, to be sent again once an AI is back.
    if (turn.text !== undefined && message.lost) transcript.push({role: 'user', text: turn.text});
    if (activating === 'own' && message.error !== 'secret') {
      activating = null;
      ownAsked = false;
      voiceTau('step-credit-error').textContent = message.error === 'refused' ? w.ownRefused : w.ownFailed;
      status('');
      render();
      return;
    }
    if (message.error === 'secret') { activating = null; tripSecret(); render(); return; }
    if (message.lost) { lose(message.error); return; }
    if (message.error === 'no_ai') { lose('down'); return; }
    activating = null;
    status(message.error === 'withheld' ? w.withheld : w.malformed);
    render();
  }

  function openProtectedField() {
    byId('v1-masked').hidden = true;
    workspace.setGateFlow('own');
    workspace.go('ai-own');
  }

  function tripSecret() {
    text.value = '';
    stopSpeech();
    byId('v1-masked').hidden = false;
    status('');
  }

  function submit(value) {
    const typed = value.trim();
    if (!typed || !active) return;
    if (secretShaped(typed)) { tripSecret(); return; }
    if (pendingTurn) { status(t().busy); return; }
    if (encoder.encode(typed).length > TURN_BYTES) {
      text.value = typed;
      status(t().tooLong);
      return;
    }
    byId('v1-masked').hidden = true;
    text.value = '';
    proposal = null;
    send(typed);
    render();
  }

  function openProposal() {
    if (!proposal) return;
    const {action, payload} = proposal;
    proposal = null;
    render();
    const machine = payload?.machine;
    const request = transcript.slice(Math.min(requestFrom, transcript.length)).filter(message => message.role === 'user')
      .map(message => message.text.trim()).filter(Boolean).join('\n');
    requestFrom = transcript.length;
    if (action === 'add_credit') workspace.openTopUp();
    else if (action === 'rent_server') workspace.startPath('rent', request);
    else if (action === 'open_server' && workspace.hasServer(machine)) workspace.openWithRequest(machine, request);
    else if (action === 'pair_server') workspace.startPath('pair');
    else if (action === 'enter_secret') openProtectedField();
    else if (action === 'remove_server' && workspace.hasServer(machine)) workspace.showServer(machine);
    else if (action === 'install_tools') {
      for (const box of document.querySelectorAll('[name="bundle-tool"]')) box.checked = !payload?.tools || payload.tools.includes(box.value);
      workspace.go('home');
    } else workspace.go('home');
  }

  async function loadVoice() {
    const generation = voiceGeneration;
    voiceLoading ??= import('../speech/engine.js').then(({createVoice}) => {
      if (generation !== voiceGeneration) return null;
      voice = createVoice({lang, onText: value => submit(value), onChange: () => {
        if (!micStart && !voice?.recording) clearStatus('mic');
        renderChat();
      }});
      return voice;
    });
    return voiceLoading;
  }

  // body[data-speech] and body[data-recognition] say what has loaded: 'loading', 'ready' or 'failed'.
  const mark = (name, value) => { document.body.dataset[name] = value; };

  function stopSpeech() {
    listening = null;
    voice?.stopSpeech();
  }

  async function listen(sentences) {
    const request = listening = {};
    const w = t();
    const language = lang;
    const generation = voiceGeneration;
    try {
      const engine = await loadVoice();
      if (!engine || request !== listening || generation !== voiceGeneration) return;
      if (!engine.ttsReady) { status(w.loadingVoice, 'voice'); mark('speech', 'loading'); }
      await engine.speak(sentences, language, () => {
        if (generation !== voiceGeneration) return;
        mark('speech', 'ready');
        clearStatus('voice');
      });
    } catch {
      if (generation !== voiceGeneration) return;
      mark('speech', 'failed');
      status(w.voiceFailed, 'voice');
      byId('v1-gate-status').textContent = w.voiceFailed;
    }
  }

  // Cancels a start that is still pending. A track that arrives for it later is stopped by the engine.
  function stopMic() {
    micStart = null;
    clearStatus('mic');
    void voice?.finishMic(false);
    renderChat();
  }

  async function mic() {
    if (!active) return;
    if (micStart) { stopMic(); return; }
    const w = t();
    const generation = voiceGeneration;
    if (voice?.recording) {
      await voice.finishMic(true).catch(() => { if (active && generation === voiceGeneration) status(w.micFailed); });
      renderChat();
      return;
    }
    const start = micStart = {};
    renderChat();
    try {
      const engine = await loadVoice();
      if (!engine || start !== micStart) return;
      if (document.body.dataset.recognition !== 'ready') { mark('recognition', 'loading'); status(w.loadingVoice, 'mic'); }
      // The load outlives a cancelled start, so its mark does too.
      await engine.loadAsr();
      if (generation !== voiceGeneration) return;
      mark('recognition', 'ready');
      if (start !== micStart) return;
      status(w.listening, 'mic');
      await engine.listen(lang);
    } catch {
      if (generation !== voiceGeneration) return;
      if (document.body.dataset.recognition !== 'ready') mark('recognition', 'failed');
      if (start === micStart) status(w.micFailed);
    } finally {
      if (start === micStart) micStart = null;
      renderChat();
    }
  }

  byId('v1-choose-credit').addEventListener('click', () => {
    lostReason = '';
    workspace.setGateFlow('credit');
    workspace.openTopUp();
  });
  byId('v1-choose-own').addEventListener('click', () => {
    lostReason = '';
    workspace.setGateFlow('own');
    workspace.go('ai-own');
  });
  byId('v1-have-server').addEventListener('click', event => { event.preventDefault(); workspace.startPath('pair'); });
  byId('v1-typed').addEventListener('click', event => { event.preventDefault(); workspace.go('home'); });
  byId('v1-chat-typed').addEventListener('click', event => { event.preventDefault(); workspace.go('home'); });
  byId('v1-open-ai').addEventListener('click', () => workspace.go(active ? 'ai-chat' : 'ai-gate'));
  byId('v1-language').addEventListener('change', event => setLanguage(event.target.value));
  byId('v1-listen').addEventListener('click', () => {
    const w = t();
    void listen([w.title, w.intro, `${w.credit}. ${byId('v1-credit-note').textContent}`, `${w.own}. ${w.ownNote}`, w.whoPays]);
  });
  byId('v1-speak').addEventListener('click', () => {
    const last = transcript.findLast(message => message.role === 'assistant');
    if (last) void listen([last.text]);
  });
  byId('v1-stop').addEventListener('click', () => { stopSpeech(); stopMic(); });
  byId('v1-mic').addEventListener('click', () => void mic());
  byId('v1-text-form').addEventListener('submit', event => { event.preventDefault(); submit(text.value); });
  text.addEventListener('input', () => { if (secretShaped(text.value)) tripSecret(); });
  byId('v1-proposal-open').addEventListener('click', openProposal);
  byId('v1-proposal-dismiss').addEventListener('click', () => { if (micStart) stopMic(); proposal = null; render(); });
  byId('v1-masked-open').addEventListener('click', openProtectedField);

  // The own-AI card: an http:// address is refused before anything is sent, with the HTTPS proxy
  // hint; a local server without a key takes the placeholder token.
  byId('v1-own-local').addEventListener('click', () => { voiceTau('poc-key').value = 'local-server-no-key'; });
  voiceTau('poc-inference-form').addEventListener('submit', event => {
    const endpoint = voiceTau('poc-endpoint').value.trim();
    if (workspace.view() === 'ai-own' && /^http:\/\//i.test(endpoint)) {
      event.preventDefault();
      event.stopImmediatePropagation();
      voiceTau('poc-key').value = '';
      byId('v1-own-hint').hidden = false;
      voiceTau('step-credit-error').textContent = 'Use an https:// address. For a local model, put an HTTPS proxy in front of it, for example: tailscale serve https / http://127.0.0.1:11434 (or Caddy with TLS).';
      return;
    }
    if (workspace.view() === 'ai-own') { voiceTau('step-credit-error').textContent = ''; ownAsked = true; }
  }, {capture: true});

  // Called with every store report: activation follows the vault, never a timer.
  function sync(store) {
    report = store;
    const unlocked = store.state === 'unlocked';
    if (!unlocked) {
      if (unlockedBefore || transcript.length || active) clear();
      unlockedBefore = false;
      return;
    }
    unlockedBefore = true;
    const view = workspace.view();
    const flow = workspace.gateFlow();
    const credit = store.credit ?? {};
    if (pendingTurn || activating) return;
    // Credit: once a positive balance is read, select the deployment's credit configuration, then test it.
    const creditView = !active && ((view === 'ai-credit' && flow === 'credit') || view === 'ai-chat');
    if (creditView && credit.can_start && !creditInvoiceOpen(credit)) {
      if (credit.selected) { activate('credit'); return; }
      const fields = defaults();
      if (!creditAsked && fields?.chat_endpoint && fields?.model) {
        creditAsked = true;
        post({credit_request: {action: 'configure', endpoint: fields.chat_endpoint, model: fields.model}});
        status(t().connecting);
        return;
      }
      if (creditAsked && store.credit_error) status(store.credit_error);
    }
    if (view === 'ai-chat' && !active && store.poc_configuration?.key_set && !credit.selected) {
      activate('own');
      return;
    }
    if (view === 'ai-chat' && !active && !credit.can_start) {
      if (credit.account && credit.balance === null && !store.credit_error) { status(t().checkingCredit); return; }
      // A returning vault whose credit is spent keeps its servers' free health on Home.
      if (!transcript.length && (store.poc_targets ?? []).length) { navigate('home'); return; }
      lose(credit.account ? 'exhausted' : 'down');
      return;
    }
    // Own AI: once the key is held, test it with the first turn.
    if (view === 'ai-own' && flow === 'own' && ownAsked && store.poc_configuration?.key_set) {
      ownAsked = false;
      activate('own');
    }
  }

  const creditInvoiceOpen = credit => {
    const latest = credit.invoices?.at(-1);
    return Boolean(latest && !['paid', 'expired_unpaid', 'abandoned'].includes(latest.outcome));
  };

  function clear() {
    transcript = [];
    requestFrom = 0;
    pendingTurn = null;
    active = activating = null;
    creditAsked = ownAsked = false;
    lostReason = '';
    proposal = null;
    text.value = '';
    byId('v1-transcript').replaceChildren();
    byId('v1-masked').hidden = true;
    stopMic();
    status('');
    voiceGeneration++;
    voice?.dispose();
    voice = null;
    voiceLoading = null;
    delete document.body.dataset.speech;
    delete document.body.dataset.recognition;
  }

  render();
  return {
    sync, receive, render, clear,
    active: () => active,
    language: () => lang,
  };
}
