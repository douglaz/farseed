// The stand-in model's conversation turns for `serve`: requests that offer only the `reply` tool.
// A set script answers in order, once each; without one, fixed replies answer. The fixture only
// serves these replies; a reply names a card for the page to offer and never runs anything.
export const CONVERSATION_SCRIPT_VERSION = 1;
export const CONVERSATION_SCRIPT_BYTES = 16384;
export const CONVERSATION_SCRIPT_REPLIES = 16;
export const CONVERSATION_ACTIONS = ['add_credit', 'rent_server', 'pair_server', 'check_health', 'open_server',
  'install_tools', 'enter_secret', 'remove_server'];

export class ConversationScriptError extends Error {}

const refuse = message => { throw new ConversationScriptError(message); };
const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

export const isConversation = request => Array.isArray(request?.tools) && request.tools.length === 1 &&
  request.tools[0]?.function?.name === 'reply';

export function parseConversationScript(body) {
  if (body.length > CONVERSATION_SCRIPT_BYTES) refuse(`script larger than ${CONVERSATION_SCRIPT_BYTES} bytes`);
  let script;
  try {
    script = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(body));
  } catch {
    refuse('script is not UTF-8 JSON');
  }
  if (!plainObject(script)) refuse('script must be a JSON object');
  for (const key of Object.keys(script)) {
    if (!['version', 'replies'].includes(key)) refuse(`unknown script field ${JSON.stringify(key)}`);
  }
  if (script.version !== CONVERSATION_SCRIPT_VERSION) refuse(`version must be ${CONVERSATION_SCRIPT_VERSION}`);
  if (!Array.isArray(script.replies) || !script.replies.length || script.replies.length > CONVERSATION_SCRIPT_REPLIES) {
    refuse(`replies must list 1 to ${CONVERSATION_SCRIPT_REPLIES} replies`);
  }
  return script.replies.map((reply, index) => {
    const where = `reply ${index + 1}`;
    if (!plainObject(reply)) refuse(`${where}: must be an object`);
    if (Object.hasOwn(reply, 'refuse')) {
      if (Object.keys(reply).length !== 1 || !['credit', 'down', 'key'].includes(reply.refuse)) {
        refuse(`${where}: refuse must be "credit", "down" or "key", alone`);
      }
      return {...reply};
    }
    for (const key of Object.keys(reply)) {
      if (!['speak', 'proposed_action', 'card_payload'].includes(key)) refuse(`${where}: unknown field ${JSON.stringify(key)}`);
    }
    if (typeof reply.speak !== 'string' || !reply.speak.trim() || !reply.speak.isWellFormed()) {
      refuse(`${where}: speak must be a nonblank string`);
    }
    if (reply.proposed_action !== undefined && reply.proposed_action !== null &&
        !CONVERSATION_ACTIONS.includes(reply.proposed_action)) {
      refuse(`${where}: proposed_action must be one of ${CONVERSATION_ACTIONS.join(', ')}`);
    }
    if (reply.card_payload !== undefined && reply.card_payload !== null && !plainObject(reply.card_payload)) {
      refuse(`${where}: card_payload must be an object`);
    }
    return structuredClone(reply);
  });
}

const openings = {
  English: 'AI active. What do you want to set up?',
  Spanish: 'IA activa. ¿Qué quieres configurar?',
  'Brazilian Portuguese': 'IA ativa. O que você quer configurar?',
};

// The turn's language, from the system prompt the page's worker sends.
export function conversationLanguage(request) {
  const system = String(request.messages?.[0]?.content ?? '');
  return Object.keys(openings).find(name => system.includes(` in ${name},`)) ?? 'English';
}

export const lastUserText = request => String(request.messages?.findLast(message => message.role === 'user')?.content ?? '');

// The fixed replies: the opening question, then a plan that offers the matching card.
export function fixedConversationReply(request) {
  const language = conversationLanguage(request);
  const text = lastUserText(request);
  if (text.startsWith('[The user has just turned on the AI.')) return {speak: openings[language]};
  const lower = text.toLowerCase();
  if (/\b(?:already have|my own server|pair|já tenho|ya tengo|emparej|parear)\b/.test(lower)) {
    return {speak: 'Let us connect the server you already have. Review the pairing card.', proposed_action: 'pair_server'};
  }
  if (/\b(?:rent|server|servidor|alug|alquil)\w*/.test(lower)) {
    return {speak: 'I suggest a small server in Europe with Hermes. Review the server card to continue.',
      proposed_action: 'rent_server', card_payload: {region: 'Europe', image: 'Debian 12', tools: ['hermes']}};
  }
  return {speak: 'Tell me what you want this server to do, and I will suggest a setup.'};
}

export function conversationResponse(reply) {
  const call = {speak: reply.speak, proposed_action: reply.proposed_action ?? null, card_payload: reply.card_payload ?? null};
  return {choices: [{finish_reason: 'tool_calls', message: {role: 'assistant', content: null, tool_calls: [
    {id: 'reply-1', type: 'function', function: {name: 'reply', arguments: JSON.stringify(call)}}]}}]};
}
