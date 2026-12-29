// ABANTO HTML5 Tokenizer & Arena DOM Builder (TypeScript mirror of abanto-html `#![no_std]`)

export type NodeKind = 'document' | 'element' | 'text' | 'comment' | 'doctype';

export interface DomAttr {
  name: string;
  value: string;
}

export interface DomNode {
  id: number;
  kind: NodeKind;
  tagName: string; // lowercase for elements, empty otherwise
  text: string;
  attrs: DomAttr[];
  parent: number | null;
  children: number[];
}

export type HtmlToken =
  | { kind: 'doctype'; name: string }
  | { kind: 'startTag'; name: string; attrs: DomAttr[]; selfClosing: boolean }
  | { kind: 'endTag'; name: string }
  | { kind: 'text'; value: string }
  | { kind: 'comment'; value: string };

export interface HtmlParseResult {
  nodes: DomNode[];
  tokens: HtmlToken[];
  errors: string[];
  rootId: number;
}

const VOID_ELEMENTS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

const RAW_TEXT_ELEMENTS = new Set(['style', 'script']);

export function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos|nbsp);/g, (_, entity: string) => {
    switch (entity) {
      case 'amp': return '&';
      case 'lt': return '<';
      case 'gt': return '>';
      case 'quot': return '"';
      case 'apos': return "'";
      case 'nbsp': return ' ';
      default:
        if (entity.startsWith('#x')) {
          const cp = parseInt(entity.slice(2), 16);
          return Number.isFinite(cp) ? String.fromCodePoint(cp) : `&${entity};`;
        }
        if (entity.startsWith('#')) {
          const cp = parseInt(entity.slice(1), 10);
          return Number.isFinite(cp) ? String.fromCodePoint(cp) : `&${entity};`;
        }
        return `&${entity};`;
    }
  });
}

export function tokenizeHtml(source: string): { tokens: HtmlToken[]; errors: string[] } {
  const tokens: HtmlToken[] = [];
  const errors: string[] = [];
  let i = 0;
  const len = source.length;
  let rawTextTag: string | null = null;

  const isSpace = (ch: string) => ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f';

  while (i < len) {
    if (rawTextTag) {
      const closePattern = `</${rawTextTag}`;
      const lowerRest = source.slice(i).toLowerCase();
      const idx = lowerRest.indexOf(closePattern);
      if (idx === -1) {
        const chunk = source.slice(i);
        if (chunk.length > 0) tokens.push({ kind: 'text', value: chunk });
        errors.push(`Unclosed <${rawTextTag}> element at EOF`);
        break;
      }
      if (idx > 0) {
        tokens.push({ kind: 'text', value: source.slice(i, i + idx) });
      }
      i += idx;
      rawTextTag = null;
      continue;
    }

    if (source[i] === '<') {
      // Comment
      if (source.startsWith('<!--', i)) {
        const end = source.indexOf('-->', i + 4);
        if (end === -1) {
          tokens.push({ kind: 'comment', value: source.slice(i + 4) });
          errors.push('Unterminated HTML comment');
          break;
        }
        tokens.push({ kind: 'comment', value: source.slice(i + 4, end) });
        i = end + 3;
        continue;
      }

      // Doctype
      if (source.slice(i, i + 9).toLowerCase() === '<!doctype') {
        const end = source.indexOf('>', i + 9);
        if (end === -1) {
          errors.push('Unterminated DOCTYPE declaration');
          break;
        }
        const name = source.slice(i + 9, end).trim() || 'html';
        tokens.push({ kind: 'doctype', name: name.toLowerCase() });
        i = end + 1;
        continue;
      }

      // End tag
      if (source[i + 1] === '/') {
        let j = i + 2;
        while (j < len && isSpace(source[j])) j++;
        const nameStart = j;
        while (j < len && /[a-zA-Z0-9:-]/.test(source[j])) j++;
        const name = source.slice(nameStart, j).toLowerCase();
        const end = source.indexOf('>', j);
        if (end === -1) {
          errors.push(`Unterminated end tag </${name}`);
          break;
        }
        if (name) {
          tokens.push({ kind: 'endTag', name });
        } else {
          errors.push(`Empty end tag at offset ${i}`);
        }
        i = end + 1;
        continue;
      }

      // Start tag
      if (i + 1 < len && /[a-zA-Z]/.test(source[i + 1])) {
        let j = i + 1;
        const nameStart = j;
        while (j < len && /[a-zA-Z0-9:-]/.test(source[j])) j++;
        const name = source.slice(nameStart, j).toLowerCase();
        const attrs: DomAttr[] = [];
        let selfClosing = false;

        while (j < len) {
          while (j < len && isSpace(source[j])) j++;
          if (j >= len) {
            errors.push(`Unterminated start tag <${name}>`);
            break;
          }
          if (source[j] === '>') {
            j++;
            break;
          }
          if (source[j] === '/' && source[j + 1] === '>') {
            selfClosing = true;
            j += 2;
            break;
          }
          const attrStart = j;
          while (j < len && !isSpace(source[j]) && source[j] !== '=' && source[j] !== '>' && source[j] !== '/') j++;
          const attrName = source.slice(attrStart, j).toLowerCase();
          if (!attrName) {
            j++;
            continue;
          }
          while (j < len && isSpace(source[j])) j++;
          let attrVal = '';
          if (source[j] === '=') {
            j++;
            while (j < len && isSpace(source[j])) j++;
            if (source[j] === '"' || source[j] === "'") {
              const quote = source[j++];
              const vStart = j;
              while (j < len && source[j] !== quote) j++;
              attrVal = decodeHtmlEntities(source.slice(vStart, j));
              if (j < len) j++;
            } else {
              const vStart = j;
              while (j < len && !isSpace(source[j]) && source[j] !== '>') j++;
              attrVal = decodeHtmlEntities(source.slice(vStart, j));
            }
          }
          attrs.push({ name: attrName, value: attrVal });
        }

        tokens.push({ kind: 'startTag', name, attrs, selfClosing });
        if (!selfClosing && RAW_TEXT_ELEMENTS.has(name)) {
          rawTextTag = name;
        }
        i = j;
        continue;
      }
    }

    // Text node
    const nextLt = source.indexOf('<', i + 1);
    const raw = nextLt === -1 ? source.slice(i) : source.slice(i, nextLt);
    tokens.push({ kind: 'text', value: decodeHtmlEntities(raw) });
    i = nextLt === -1 ? len : nextLt;
  }

  return { tokens, errors };
}

export function parseHtml(source: string): HtmlParseResult {
  const { tokens, errors } = tokenizeHtml(source);
  const nodes: DomNode[] = [];

  const allocNode = (kind: NodeKind, tagName = '', text = '', attrs: DomAttr[] = []): number => {
    const id = nodes.length;
    nodes.push({ id, kind, tagName, text, attrs, parent: null, children: [] });
    return id;
  };

  const appendChild = (parentId: number, childId: number) => {
    nodes[childId].parent = parentId;
    nodes[parentId].children.push(childId);
  };

  const rootId = allocNode('document');
  const openStack: number[] = [rootId];

  for (const tok of tokens) {
    const currentId = openStack[openStack.length - 1];
    switch (tok.kind) {
      case 'doctype': {
        const id = allocNode('doctype', tok.name, `<!DOCTYPE ${tok.name}>`);
        appendChild(currentId, id);
        break;
      }
      case 'comment': {
        const id = allocNode('comment', '', tok.value);
        appendChild(currentId, id);
        break;
      }
      case 'text': {
        if (tok.value.trim().length === 0 && nodes[currentId].kind === 'document') break;
        const id = allocNode('text', '', tok.value);
        appendChild(currentId, id);
        break;
      }
      case 'startTag': {
        // Basic implicit close for consecutive <p> or <li>
        if (tok.name === 'p' && openStack.some((id) => nodes[id].tagName === 'p')) {
          while (openStack.length > 1) {
            const top = openStack.pop()!;
            if (nodes[top].tagName === 'p') break;
          }
        }
        const parentNow = openStack[openStack.length - 1];
        const elId = allocNode('element', tok.name, '', tok.attrs);
        appendChild(parentNow, elId);
        if (!tok.selfClosing && !VOID_ELEMENTS.has(tok.name)) {
          openStack.push(elId);
        }
        break;
      }
      case 'endTag': {
        let matchIdx = -1;
        for (let s = openStack.length - 1; s >= 1; s--) {
          if (nodes[openStack[s]].tagName === tok.name) {
            matchIdx = s;
            break;
          }
        }
        if (matchIdx === -1) {
          errors.push(`Unexpected closing tag </${tok.name}>`);
        } else {
          if (matchIdx !== openStack.length - 1) {
            errors.push(`Implicitly closed unclosed elements before </${tok.name}>`);
          }
          openStack.length = matchIdx;
        }
        break;
      }
    }
  }

  return { nodes, tokens, errors, rootId };
}

export function getAttr(node: DomNode, name: string): string | undefined {
  return node.attrs.find((a) => a.name === name)?.value;
}

export function getTextContent(nodes: DomNode[], nodeId: number): string {
  const node = nodes[nodeId];
  if (!node) return '';
  if (node.kind === 'text') return node.text;
  return node.children.map((cid) => getTextContent(nodes, cid)).join('');
}

export function extractStyleBlocks(nodes: DomNode[]): string {
  const chunks: string[] = [];
  for (const node of nodes) {
    if (node.kind === 'element' && node.tagName === 'style') {
      chunks.push(getTextContent(nodes, node.id));
    }
  }
  return chunks.join('\n');
}

export function extractScriptBlocks(nodes: DomNode[]): string {
  const chunks: string[] = [];
  for (const node of nodes) {
    if (node.kind === 'element' && node.tagName === 'script') {
      chunks.push(getTextContent(nodes, node.id));
    }
  }
  return chunks.join('\n');
}
