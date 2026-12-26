export type SyntaxLanguage = 'json' | 'yaml' | 'http' | 'shell' | 'plain';

export interface SyntaxToken {
  readonly kind: 'plain' | 'key' | 'str' | 'num' | 'bool' | 'comment' | 'punct' | 'flag' | 'header';
  readonly value: string;
}

/**
 * Dependency-free, linear-time syntax tokenizer for JSON, YAML, HTTP, and shell snippets.
 * Strictly renders as React text spans (zero dangerouslySetInnerHTML, zero XSS risk).
 */
export function tokenizeCode(code: string, lang: SyntaxLanguage): readonly SyntaxToken[] {
  if (lang === 'plain') {
    return [{ kind: 'plain', value: code }];
  }

  const lines = code.split('\n');
  const out: SyntaxToken[] = [];

  lines.forEach((line, lineIdx) => {
    if (lineIdx > 0) {
      out.push({ kind: 'plain', value: '\n' });
    }
    if (lang === 'json') {
      tokenizeJsonLine(line, out);
    } else if (lang === 'yaml') {
      tokenizeYamlLine(line, out);
    } else if (lang === 'http') {
      tokenizeHttpLine(line, out);
    } else if (lang === 'shell') {
      tokenizeShellLine(line, out);
    }
  });

  return out;
}

function tokenizeJsonLine(line: string, out: SyntaxToken[]): void {
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)|([{}[\],:])/g;
  let last = 0;
  let match: RegExpExecArray | null = re.exec(line);
  while (match !== null) {
    if (match.index > last) {
      out.push({ kind: 'plain', value: line.slice(last, match.index) });
    }
    const [full, str, colon, boolLit, numLit, punct] = match;
    if (str !== undefined) {
      if (colon !== undefined) {
        out.push({ kind: 'key', value: str });
        out.push({ kind: 'punct', value: colon });
      } else {
        out.push({ kind: 'str', value: str });
      }
    } else if (boolLit !== undefined) {
      out.push({ kind: 'bool', value: boolLit });
    } else if (numLit !== undefined) {
      out.push({ kind: 'num', value: numLit });
    } else if (punct !== undefined) {
      out.push({ kind: 'punct', value: punct });
    } else {
      out.push({ kind: 'plain', value: full });
    }
    last = match.index + full.length;
    match = re.exec(line);
  }
  if (last < line.length) {
    out.push({ kind: 'plain', value: line.slice(last) });
  }
}

function tokenizeYamlLine(line: string, out: SyntaxToken[]): void {
  const commentIdx = findYamlComment(line);
  const codePart = commentIdx >= 0 ? line.slice(0, commentIdx) : line;
  const commentPart = commentIdx >= 0 ? line.slice(commentIdx) : '';

  const keyMatch = /^(\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(:)(\s*)(.*)$/.exec(codePart);
  if (keyMatch) {
    const [, prefix = '', key = '', colon = '', space = '', rest = ''] = keyMatch;
    if (prefix) out.push({ kind: 'punct', value: prefix });
    out.push({ kind: 'key', value: key });
    out.push({ kind: 'punct', value: colon });
    if (space) out.push({ kind: 'plain', value: space });
    if (rest) {
      const trimmed = rest.trim();
      if (/^(true|false|null)$/i.test(trimmed)) {
        out.push({ kind: 'bool', value: rest });
      } else if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
        out.push({ kind: 'num', value: rest });
      } else if (
        (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
        (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
        /^(allow|warn|block|ask|deny|inherit|json|stdout|info|balanced)$/.test(trimmed)
      ) {
        out.push({ kind: 'str', value: rest });
      } else {
        out.push({ kind: 'plain', value: rest });
      }
    }
  } else if (codePart) {
    const listMatch = /^(\s*-\s+)(.*)$/.exec(codePart);
    if (listMatch) {
      out.push({ kind: 'punct', value: listMatch[1] ?? '' });
      out.push({ kind: 'str', value: listMatch[2] ?? '' });
    } else {
      out.push({ kind: 'plain', value: codePart });
    }
  }

  if (commentPart) {
    out.push({ kind: 'comment', value: commentPart });
  }
}

function findYamlComment(line: string): number {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || line[i - 1] === ' ')) {
      return i;
    }
  }
  return -1;
}

function tokenizeHttpLine(line: string, out: SyntaxToken[]): void {
  const reqMatch = /^(GET|POST|PUT|DELETE|CONNECT|HEAD|OPTIONS)(\s+)(\S+)(\s+)(HTTP\/\d(?:\.\d)?)$/.exec(
    line,
  );
  if (reqMatch) {
    out.push({ kind: 'flag', value: reqMatch[1] ?? '' });
    out.push({ kind: 'plain', value: reqMatch[2] ?? '' });
    out.push({ kind: 'str', value: reqMatch[3] ?? '' });
    out.push({ kind: 'plain', value: reqMatch[4] ?? '' });
    out.push({ kind: 'num', value: reqMatch[5] ?? '' });
    return;
  }

  const hdrMatch = /^([A-Za-z0-9-]+)(:)(\s*)(.*)$/.exec(line);
  if (hdrMatch) {
    out.push({ kind: 'header', value: hdrMatch[1] ?? '' });
    out.push({ kind: 'punct', value: hdrMatch[2] ?? '' });
    out.push({ kind: 'plain', value: hdrMatch[3] ?? '' });
    out.push({ kind: 'str', value: hdrMatch[4] ?? '' });
    return;
  }

  out.push({ kind: 'plain', value: line });
}

function tokenizeShellLine(line: string, out: SyntaxToken[]): void {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#')) {
    out.push({ kind: 'comment', value: line });
    return;
  }

  const re = /("(?:\\.|[^"\\])*")|(--?[A-Za-z0-9-]+)|(\s+)|(\bhttps?:\/\/\S+)|([|&;<>]+)/g;
  let last = 0;
  let firstWord = true;
  let match: RegExpExecArray | null = re.exec(line);
  while (match !== null) {
    if (match.index > last) {
      const seg = line.slice(last, match.index);
      if (firstWord && seg.trim().length > 0) {
        out.push({ kind: 'key', value: seg });
        firstWord = false;
      } else {
        out.push({ kind: 'plain', value: seg });
      }
    }
    const [full, str, flag, space, url, op] = match;
    if (str !== undefined) {
      out.push({ kind: 'str', value: str });
      firstWord = false;
    } else if (flag !== undefined) {
      out.push({ kind: 'flag', value: flag });
      firstWord = false;
    } else if (url !== undefined) {
      out.push({ kind: 'str', value: url });
      firstWord = false;
    } else if (op !== undefined) {
      out.push({ kind: 'punct', value: op });
      firstWord = true;
    } else if (space !== undefined) {
      out.push({ kind: 'plain', value: space });
    } else {
      out.push({ kind: 'plain', value: full });
    }
    last = match.index + full.length;
    match = re.exec(line);
  }
  if (last < line.length) {
    const tail = line.slice(last);
    out.push({ kind: firstWord ? 'key' : 'plain', value: tail });
  }
}

export function detectLanguage(title?: string, code = ''): SyntaxLanguage {
  const hint = (title ?? '').toLowerCase();
  if (hint.includes('json') || hint.includes('receipt') || hint.includes('response')) {
    return 'json';
  }
  if (hint.includes('yaml') || hint.includes('policy') || hint.includes('invariant')) {
    return 'yaml';
  }
  if (hint.includes('/fetch') || /^(GET|POST|CONNECT|PUT)\s/.test(code.trim())) {
    return 'http';
  }
  if (hint.includes('command') || hint.includes('build') || hint.includes('demo') || hint.includes('verify')) {
    return 'shell';
  }
  const t = code.trim();
  if (t.startsWith('{') || t.startsWith('[')) return 'json';
  if (t.startsWith('#') || t.startsWith('./') || t.startsWith('git ') || t.startsWith('watchman ')) {
    return 'shell';
  }
  if (/^[a-z_]+:/m.test(t) && !t.startsWith('GET ')) return 'yaml';
  return 'plain';
}
