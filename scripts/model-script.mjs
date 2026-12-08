// The stand-in model's script for `serve`: a versioned list of the replies it gives, in order.
// The fixture only checks and serves these replies; it never runs anything from them.
export const MODEL_SCRIPT_VERSION = 1;
export const MODEL_SCRIPT_BYTES = 65536;
export const MODEL_SCRIPT_REPLIES = 32;
const FIELDS = {propose_declaration: ['tool', 'declaration'], exec: ['tool', 'command'], done: ['tool']};

export class ModelScriptError extends Error {}

function refuse(message) {
  throw new ModelScriptError(message);
}

const plainObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);

// Every key and string must be well-formed Unicode: JSON escapes can name a lone surrogate,
// which strict readers downstream refuse.
function wellFormed(value) {
  if (typeof value === 'string') return value.isWellFormed();
  if (Array.isArray(value)) return value.every(wellFormed);
  if (plainObject(value)) return Object.entries(value).every(([key, item]) => key.isWellFormed() && wellFormed(item));
  return true;
}

// Whether each command fits the page's launch limit is checked by the fixture server, with the
// page's own rule.
export function parseModelScript(body) {
  if (body.length > MODEL_SCRIPT_BYTES) refuse(`script larger than ${MODEL_SCRIPT_BYTES} bytes`);
  let script;
  try {
    script = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(body));
  } catch {
    refuse('script is not UTF-8 JSON');
  }
  if (!plainObject(script)) refuse('script must be a JSON object');
  if (!wellFormed(script)) refuse('script holds a string that is not well-formed Unicode');
  for (const key of Object.keys(script)) {
    if (!['version', 'replies'].includes(key)) refuse(`unknown script field ${JSON.stringify(key)}`);
  }
  if (script.version !== MODEL_SCRIPT_VERSION) refuse(`version must be ${MODEL_SCRIPT_VERSION}`);
  if (!Array.isArray(script.replies) || !script.replies.length || script.replies.length > MODEL_SCRIPT_REPLIES) {
    refuse(`replies must list 1 to ${MODEL_SCRIPT_REPLIES} replies`);
  }
  return script.replies.map((reply, index) => {
    const where = `reply ${index + 1}`;
    if (!plainObject(reply) || typeof reply.tool !== 'string' || !Object.hasOwn(FIELDS, reply.tool)) {
      refuse(`${where}: tool must be propose_declaration, exec or done`);
    }
    for (const key of Object.keys(reply)) {
      if (!FIELDS[reply.tool].includes(key)) refuse(`${where}: unknown field ${JSON.stringify(key)} for ${reply.tool}`);
    }
    if (reply.tool === 'propose_declaration' && Object.hasOwn(reply, 'declaration') && !plainObject(reply.declaration)) {
      refuse(`${where}: declaration must be a JSON object`);
    }
    if (reply.tool === 'exec') {
      if (typeof reply.command !== 'string' || !reply.command.trim() || reply.command.includes('\0')) {
        refuse(`${where}: command must be a nonblank string without NUL`);
      }
    }
    return structuredClone(reply);
  });
}
