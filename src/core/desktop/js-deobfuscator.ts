export interface JsDeobfuscationResult {
  code: string;
  escapesDecoded: number;
  stringArraysResolved: number;
  concatenationsFolded: number;
  bracketsNormalized: number;
  formatted: boolean;
  changed: boolean;
}

const JS_RESERVED = new Set([
  'await', 'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger',
  'default', 'delete', 'do', 'else', 'enum', 'export', 'extends', 'false',
  'finally', 'for', 'function', 'if', 'import', 'in', 'instanceof', 'new',
  'null', 'return', 'super', 'switch', 'this', 'throw', 'true', 'try',
  'typeof', 'var', 'void', 'while', 'with', 'yield', 'let', 'static',
]);

function escapeForQuote(ch: string, quote: string): string {
  if (ch === '\\') return '\\\\';
  if (ch === quote) return `\\${quote}`;
  if (ch === '\n') return '\\n';
  if (ch === '\r') return '\\r';
  if (ch === '\t') return '\\t';
  if (ch === '\u2028') return '\\u2028';
  if (ch === '\u2029') return '\\u2029';
  return ch;
}

function decodeStringLiteralBody(body: string, quote: string): { decoded: string; count: number } {
  let out = '';
  let count = 0;
  let i = 0;
  while (i < body.length) {
    if (body[i] === '\\' && i + 1 < body.length) {
      const next = body[i + 1];
      if (next === 'x' && i + 3 < body.length && /^[0-9a-fA-F]{2}$/.test(body.slice(i + 2, i + 4))) {
        const code = parseInt(body.slice(i + 2, i + 4), 16);
        if (code >= 0x20 && code <= 0x7e) {
          out += escapeForQuote(String.fromCharCode(code), quote);
          count += 1;
          i += 4;
          continue;
        }
      } else if (next === 'u') {
        if (body[i + 2] === '{') {
          const closeIdx = body.indexOf('}', i + 3);
          if (closeIdx > i + 3) {
            const hex = body.slice(i + 3, closeIdx);
            if (/^[0-9a-fA-F]{1,6}$/.test(hex)) {
              const cp = parseInt(hex, 16);
              if (cp >= 0x20 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
                out += escapeForQuote(String.fromCodePoint(cp), quote);
                count += 1;
                i = closeIdx + 1;
                continue;
              }
            }
          }
        } else if (i + 5 < body.length && /^[0-9a-fA-F]{4}$/.test(body.slice(i + 2, i + 6))) {
          const code = parseInt(body.slice(i + 2, i + 6), 16);
          if (code >= 0x20 && code <= 0x7e) {
            out += escapeForQuote(String.fromCharCode(code), quote);
            count += 1;
            i += 6;
            continue;
          }
        }
      }
      // Preserve any other escape sequence intact (including \\)
      out += body[i] + next;
      i += 2;
      continue;
    }
    out += body[i];
    i += 1;
  }
  return { decoded: out, count };
}

/**
 * Pass 1: Decodes `\xHH` and `\uHHHH` / `\u{H...}` inside single/double string literals
 * while skipping comments and preserving escaped backslashes (`\\x41`).
 */
function decodeEscapesInStrings(source: string): { code: string; escapesDecoded: number } {
  let out = '';
  let escapesDecoded = 0;
  let i = 0;
  const len = source.length;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    if (ch === '/' && next === '/') {
      const end = source.indexOf('\n', i);
      const slice = end === -1 ? source.slice(i) : source.slice(i, end);
      out += slice;
      i += slice.length;
      continue;
    }

    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      const slice = end === -1 ? source.slice(i) : source.slice(i, end + 2);
      out += slice;
      i += slice.length;
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === quote) {
          break;
        }
        if (source[j] === '\n') {
          break;
        }
        j += 1;
      }
      if (j < len && source[j] === quote) {
        const body = source.slice(i + 1, j);
        const res = decodeStringLiteralBody(body, quote);
        out += quote + res.decoded + quote;
        escapesDecoded += res.count;
        i = j + 1;
        continue;
      }
    }

    out += ch;
    i += 1;
  }

  return { code: out, escapesDecoded };
}

/**
 * Pass 2: Resolves immutable static string-table lookup arrays like:
 *   const _0x1a2b = ['alpha', 'beta']; ... _0x1a2b[0] -> 'alpha'
 */
function resolveStaticStringArrays(source: string): { code: string; resolved: number } {
  const declRe = /\b(?:const|var|let)\s+(_0x[0-9a-fA-F]+|[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[((?:\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")\s*,?)+)\]\s*;/g;
  const tables = new Map<string, string[]>();

  for (const match of source.matchAll(declRe)) {
    const varName = match[1];
    const arrayBody = match[2];

    // Guard against mutation (push/pop/shift/unshift/splice or index reassignment)
    const mutationRe = new RegExp(
      `\\b${varName}\\s*(?:\\.\\s*(?:push|pop|shift|unshift|splice|reverse|sort)\\b|\\[[^\\]]+\\]\\s*=)`
    );
    if (mutationRe.test(source)) continue;

    // Extract elements safely
    const elems: string[] = [];
    const elemRe = /'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)"/g;
    for (const em of arrayBody.matchAll(elemRe)) {
      elems.push(em[1] ?? em[2] ?? '');
    }
    if (elems.length > 0 && elems.length <= 512) {
      tables.set(varName, elems);
    }
  }

  if (tables.size === 0) {
    return { code: source, resolved: 0 };
  }

  let code = source;
  let resolved = 0;
  for (const [varName, elems] of tables) {
    const lookupRe = new RegExp(`\\b${varName}\\s*\\[\\s*(0x[0-9a-fA-F]+|\\d+)\\s*\\]`, 'g');
    code = code.replace(lookupRe, (full, idxRaw: string) => {
      const idx = idxRaw.startsWith('0x') ? parseInt(idxRaw, 16) : parseInt(idxRaw, 10);
      if (idx >= 0 && idx < elems.length) {
        resolved += 1;
        const val = elems[idx].replace(/'/g, "\\'");
        return `'${val}'`;
      }
      return full;
    });
  }

  return { code, resolved };
}

/**
 * Pass 3: Folds adjacent constant string concatenations (`'a' + 'b'` -> `'ab'`).
 */
function foldStringConcatenations(source: string): { code: string; folded: number } {
  let code = source;
  let folded = 0;

  const singleRe = /'((?:\\.|[^'\\\n])*)'\s*\+\s*'((?:\\.|[^'\\\n])*)'/g;
  const doubleRe = /"((?:\\.|[^"\\\n])*)"\s*\+\s*"((?:\\.|[^"\\\n])*)"/g;

  for (let pass = 0; pass < 12; pass++) {
    let passCount = 0;
    code = code.replace(singleRe, (_, a: string, b: string) => {
      passCount += 1;
      return `'${a}${b}'`;
    });
    code = code.replace(doubleRe, (_, a: string, b: string) => {
      passCount += 1;
      return `"${a}${b}"`;
    });
    folded += passCount;
    if (passCount === 0) break;
  }

  return { code, folded };
}

/**
 * Pass 4: Normalizes `obj["propName"]` and `obj['propName']` to `obj.propName`
 * when `propName` is a safe non-reserved JS identifier.
 */
function normalizeBracketAccess(source: string): { code: string; normalized: number } {
  let normalized = 0;
  const bracketRe = /(\b[A-Za-z_$][A-Za-z0-9_$]*|\)|\])\s*\[\s*(['"])([A-Za-z_$][A-Za-z0-9_$]*)\2\s*\]/g;
  const code = source.replace(bracketRe, (full, lhs: string, _q: string, prop: string) => {
    if (JS_RESERVED.has(prop)) return full;
    normalized += 1;
    return `${lhs}.${prop}`;
  });
  return { code, normalized };
}

/**
 * Pass 5: Deterministic lightweight JS beautifier for minified Electron bundles.
 * Preserves strings, template literals, and comments verbatim.
 */
export function formatMinifiedJs(source: string): string {
  let out = '';
  let indent = 0;
  let i = 0;
  const len = source.length;
  let parenDepth = 0;
  let inForHeader = false;
  let forParenDepth = 0;

  const pushNewline = () => {
    out = out.replace(/[ \t]+$/, '');
    out += '\n' + '  '.repeat(Math.max(0, indent));
  };

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    // Comments
    if (ch === '/' && next === '/') {
      const end = source.indexOf('\n', i);
      const slice = end === -1 ? source.slice(i) : source.slice(i, end);
      out += slice;
      i += slice.length;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      const slice = end === -1 ? source.slice(i) : source.slice(i, end + 2);
      out += slice;
      i += slice.length;
      continue;
    }

    // Strings & template literals
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (source[j] === '\\') {
          j += 2;
          continue;
        }
        if (source[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += source.slice(i, j);
      i = j;
      continue;
    }

    // Track `for (...)` so semicolons inside `for` header stay on one line
    if (
      ch === 'f' &&
      source.slice(i, i + 3) === 'for' &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(source[i - 1])) &&
      !/[A-Za-z0-9_$]/.test(source[i + 3] ?? '')
    ) {
      inForHeader = true;
      forParenDepth = parenDepth;
      out += 'for';
      i += 3;
      continue;
    }

    if (ch === '(') {
      parenDepth += 1;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      if (inForHeader && parenDepth <= forParenDepth) {
        inForHeader = false;
      }
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '{') {
      out += ' {\n';
      indent += 1;
      out += '  '.repeat(indent);
      i += 1;
      while (i < len && (source[i] === ' ' || source[i] === '\t' || source[i] === '\r' || source[i] === '\n')) {
        i += 1;
      }
      continue;
    }

    if (ch === '}') {
      indent = Math.max(0, indent - 1);
      pushNewline();
      out += '}';
      i += 1;
      const peek = source.slice(i).trimStart()[0];
      if (peek && peek !== ';' && peek !== ',' && peek !== ')' && peek !== ']') {
        pushNewline();
        while (i < len && (source[i] === ' ' || source[i] === '\t' || source[i] === '\r' || source[i] === '\n')) {
          i += 1;
        }
      }
      continue;
    }

    if (ch === ';' && !inForHeader) {
      out += ';';
      i += 1;
      const rest = source.slice(i);
      if (rest.trim().length > 0 && !rest.trimStart().startsWith('}')) {
        pushNewline();
        while (i < len && (source[i] === ' ' || source[i] === '\t' || source[i] === '\r' || source[i] === '\n')) {
          i += 1;
        }
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out.replace(/\n{3,}/g, '\n\n').trim() + '\n';
}

export function looksMinifiedJs(source: string): boolean {
  const lines = source.split(/\r?\n/);
  if (source.length < 120) return false;
  const avgLen = source.length / Math.max(1, lines.length);
  return avgLen > 120 || (lines.length <= 3 && source.length > 180);
}

/**
 * Deterministic JavaScript / Electron deobfuscator (AI strictly OFF).
 */
export function deobfuscateJsSource(
  source: string,
  options: { forceFormat?: boolean } = {}
): JsDeobfuscationResult {
  const step1 = decodeEscapesInStrings(source);
  const step2 = resolveStaticStringArrays(step1.code);
  const step3 = foldStringConcatenations(step2.code);
  const step4 = normalizeBracketAccess(step3.code);

  let code = step4.code;
  let formatted = false;
  if (options.forceFormat || looksMinifiedJs(code)) {
    code = formatMinifiedJs(code);
    formatted = true;
  }

  return {
    code,
    escapesDecoded: step1.escapesDecoded,
    stringArraysResolved: step2.resolved,
    concatenationsFolded: step3.folded,
    bracketsNormalized: step4.normalized,
    formatted,
    changed: code !== source,
  };
}
