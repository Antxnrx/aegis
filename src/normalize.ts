/**
 * Normalization pipeline: before scanning, collapse the input so attackers
 * cannot hide payloads behind encodings, invisible characters, or homoglyphs.
 */

const ZERO_WIDTH = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u180E]/g;

const CONTROL_CHARS = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/g;

const HOMOGLYPH_MAP: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
  "Р": "P", "С": "C", "Т": "T", "Х": "X",
  "ı": "i", "ɑ": "a", "ο": "o", "ѕ": "s", "ԁ": "d", "ɡ": "g",
  "𝐚": "a", "𝐛": "b", "𝐜": "c",
};

export function stripInvisibles(input: string): string {
  return input.replace(ZERO_WIDTH, "").replace(CONTROL_CHARS, "");
}

export function foldHomoglyphs(input: string): string {
  let out = "";
  for (const ch of input) {
    out += HOMOGLYPH_MAP[ch] ?? ch;
  }
  return out;
}

export function normalizeUnicode(input: string): string {
  return input.normalize("NFKC");
}

export function collapseWhitespace(input: string): string {
  return input.replace(/\s+/g, " ").trim();
}

export function normalize(input: string): string {
  return collapseWhitespace(
    foldHomoglyphs(normalizeUnicode(stripInvisibles(input))),
  ).toLowerCase();
}

const BASE64_RE = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;
const HEX_RE = /\b(?:[0-9a-fA-F]{2}\s?){12,}\b/g;

export function decodeCandidates(input: string): string[] {
  const results: string[] = [];
  for (const m of input.matchAll(BASE64_RE)) {
    try {
      const decoded = Buffer.from(m[0], "base64").toString("utf8");
      if (isMostlyPrintable(decoded)) results.push(decoded);
    } catch {
      // ignore bad base64
    }
  }
  for (const m of input.matchAll(HEX_RE)) {
    try {
      const hex = m[0].replace(/\s/g, "");
      if (hex.length % 2 !== 0) continue;
      const bytes = Buffer.from(hex, "hex").toString("utf8");
      if (isMostlyPrintable(bytes)) results.push(bytes);
    } catch {
      // ignore bad hex
    }
  }
  for (const m of input.matchAll(/((?:\\u[0-9a-fA-F]{4}){4,})/g)) {
    try {
      const decoded = m[0].replace(
        /\\u([0-9a-fA-F]{4})/g,
        (_, h) => String.fromCharCode(parseInt(h, 16)),
      );
      if (isMostlyPrintable(decoded)) results.push(decoded);
    } catch {
      // ignore
    }
  }
  return results;
}

function isMostlyPrintable(s: string): boolean {
  if (s.length < 4) return false;
  let printable = 0;
  for (const ch of s) {
    const code = ch.charCodeAt(0);
    if (code >= 32 && code < 127) printable++;
    else if (ch === "\n" || ch === "\t") printable++;
  }
  return printable / s.length > 0.8;
}
