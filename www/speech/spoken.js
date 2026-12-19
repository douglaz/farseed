// How a sentence is read aloud: acronyms letter by letter and port numbers digit by digit, in the
// reader's language, so the voice doesn't guess at them.
const digits = {
  en: ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'],
  pt: ['zero', 'um', 'dois', 'três', 'quatro', 'cinco', 'seis', 'sete', 'oito', 'nove'],
  es: ['cero', 'uno', 'dos', 'tres', 'cuatro', 'cinco', 'seis', 'siete', 'ocho', 'nueve'],
};
const port = {en: 'port', pt: 'porta', es: 'puerto'};
const acronyms = /\b(?:SSH|HTTPS?|DNS|CPU|RAM|VPS|URL|API|TCP|UDP|IP|CLI|UFW|SSD)\b/g;
const ai = {en: 'A I', pt: 'I A', es: 'I A'};

export function spokenForm(text, lang) {
  const words = digits[lang] ?? digits.en;
  return String(text)
    .replace(/\bNginx\b/gi, 'engine x')
    .replace(/\b(?:AI|IA)\b/g, ai[lang] ?? ai.en)
    .replace(acronyms, match => match.split('').join(' '))
    .replace(new RegExp(`\\b(${port.en}|${port.pt}|${port.es}|:)\\s?(\\d{2,5})\\b`, 'gi'),
      (_, word, number) => `${word === ':' ? port[lang] ?? port.en : word} ${[...number].map(d => words[d]).join(' ')}`)
    .replace(/\b(443|8080|11434)\b/g, number => [...number].map(d => words[d]).join(' '));
}
