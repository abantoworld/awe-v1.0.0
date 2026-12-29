// ABANTO CSS Parser, Specificity Calculator, Cascade & Computed Style Engine

import type { DomNode } from './htmlParser';
import { getAttr } from './htmlParser';

export type Specificity = [number, number, number]; // [id, class, type]

export interface CssDeclaration {
  property: string;
  value: string;
  important: boolean;
}

export interface CssSelector {
  raw: string;
  tag: string | null;
  id: string | null;
  classes: string[];
  specificity: Specificity;
}

export interface CssRule {
  selectors: CssSelector[];
  declarations: CssDeclaration[];
  order: number;
}

export interface ComputedStyle {
  display: 'block' | 'inline' | 'flex' | 'none';
  flexDirection: 'row' | 'column';
  justifyContent: 'flex-start' | 'center' | 'space-between' | 'flex-end';
  alignItems: 'stretch' | 'flex-start' | 'center' | 'flex-end';
  gap: number;
  width: number | null;
  height: number | null;
  marginTop: number;
  marginRight: number;
  marginBottom: number;
  marginLeft: number;
  paddingTop: number;
  paddingRight: number;
  paddingBottom: number;
  paddingLeft: number;
  borderWidth: number;
  borderColor: string;
  borderRadius: number;
  backgroundColor: string;
  color: string;
  fontSize: number;
  fontWeight: number;
  lineHeight: number;
  textAlign: 'left' | 'center' | 'right';
}

export interface StyleMatch {
  selector: string;
  specificity: Specificity;
  property: string;
  value: string;
  important: boolean;
}

export const USER_AGENT_CSS = `
html, body { display: block; color: #0f172a; background-color: #ffffff; font-size: 14px; }
head, style, script, meta, title, link { display: none; }
div, section, main, header, footer, nav, article, ul, li, form { display: block; }
h1 { display: block; font-size: 24px; font-weight: 700; margin: 0 0 10px 0; }
h2 { display: block; font-size: 18px; font-weight: 600; margin: 12px 0 8px 0; }
h3 { display: block; font-size: 15px; font-weight: 600; margin: 8px 0 6px 0; }
p { display: block; font-size: 14px; margin: 0 0 10px 0; line-height: 1.5; }
span, a, strong, em, code, b { display: inline; }
a { color: #1d4ed8; }
button { display: inline; padding: 8px 14px; background-color: #0f172a; color: #ffffff; border-radius: 6px; font-weight: 600; }
`;

export function parseSelector(raw: string): CssSelector {
  const cleaned = raw.trim();
  let tag: string | null = null;
  let id: string | null = null;
  const classes: string[] = [];

  // Parse simple selector (and last compound part for descendant selectors)
  const parts = cleaned.split(/\s+/);
  const target = parts[parts.length - 1] || '';

  let specId = 0;
  let specClass = 0;
  let specType = 0;

  for (const part of parts) {
    const idMatches = part.match(/#[a-zA-Z0-9_-]+/g);
    const clsMatches = part.match(/\.[a-zA-Z0-9_-]+/g);
    const typeMatch = part.match(/^[a-zA-Z][a-zA-Z0-9-]*/);
    if (idMatches) specId += idMatches.length;
    if (clsMatches) specClass += clsMatches.length;
    if (typeMatch) specType += 1;
  }

  const tId = target.match(/#([a-zA-Z0-9_-]+)/);
  if (tId) id = tId[1];
  const tCls = target.matchAll(/\.([a-zA-Z0-9_-]+)/g);
  for (const m of tCls) classes.push(m[1]);
  const tTag = target.match(/^([a-zA-Z][a-zA-Z0-9-]*)/);
  if (tTag) tag = tTag[1].toLowerCase();

  return {
    raw: cleaned,
    tag,
    id,
    classes,
    specificity: [specId, specClass, specType],
  };
}

export function parseCss(source: string): CssRule[] {
  const stripped = source.replace(/\/\*[\s\S]*?\*\//g, '');
  const rules: CssRule[] = [];
  let i = 0;
  let order = 0;

  while (i < stripped.length) {
    const open = stripped.indexOf('{', i);
    if (open === -1) break;
    const selectorList = stripped.slice(i, open).trim();
    const close = stripped.indexOf('}', open + 1);
    if (close === -1) break;
    const body = stripped.slice(open + 1, close).trim();
    i = close + 1;

    if (!selectorList || selectorList.startsWith('@')) continue;

    const selectors = selectorList
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map(parseSelector);

    const declarations: CssDeclaration[] = [];
    for (const decl of body.split(';')) {
      const colon = decl.indexOf(':');
      if (colon === -1) continue;
      const property = decl.slice(0, colon).trim().toLowerCase();
      let value = decl.slice(colon + 1).trim();
      let important = false;
      if (value.endsWith('!important')) {
        important = true;
        value = value.slice(0, -10).trim();
      }
      if (property && value) {
        declarations.push({ property, value, important });
      }
    }

    if (selectors.length > 0 && declarations.length > 0) {
      rules.push({ selectors, declarations, order: order++ });
    }
  }

  return rules;
}

function parseLengthPx(raw: string, baseFontSize = 14): number | null {
  const v = raw.trim().toLowerCase();
  if (v === '0' || v === 'none' || v === 'auto') return 0;
  const px = v.match(/^(-?\d+(?:\.\d+)?)px$/);
  if (px) return parseFloat(px[1]);
  const rem = v.match(/^(-?\d+(?:\.\d+)?)rem$/);
  if (rem) return parseFloat(rem[1]) * 14;
  const em = v.match(/^(-?\d+(?:\.\d+)?)em$/);
  if (em) return parseFloat(em[1]) * baseFontSize;
  const num = v.match(/^(-?\d+(?:\.\d+)?)$/);
  if (num) return parseFloat(num[1]);
  return null;
}

function parseBoxEdges(raw: string, baseFontSize: number): [number, number, number, number] {
  const parts = raw.trim().split(/\s+/).map((p) => parseLengthPx(p, baseFontSize) ?? 0);
  if (parts.length === 1) return [parts[0], parts[0], parts[0], parts[0]];
  if (parts.length === 2) return [parts[0], parts[1], parts[0], parts[1]];
  if (parts.length === 3) return [parts[0], parts[1], parts[2], parts[1]];
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0, parts[3] ?? 0];
}

function matchSimpleSelector(node: DomNode, sel: CssSelector): boolean {
  if (node.kind !== 'element') return false;
  if (sel.raw === '*') return true;
  if (sel.tag && node.tagName !== sel.tag) return false;
  if (sel.id && getAttr(node, 'id') !== sel.id) return false;
  if (sel.classes.length > 0) {
    const classAttr = (getAttr(node, 'class') || '').split(/\s+/).filter(Boolean);
    for (const c of sel.classes) {
      if (!classAttr.includes(c)) return false;
    }
  }
  return true;
}

function compareSpecificity(a: Specificity, b: Specificity): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  return a[2] - b[2];
}

export function matchSelector(nodes: DomNode[], nodeId: number, sel: CssSelector): boolean {
  const node = nodes[nodeId];
  if (!node || node.kind !== 'element') return false;

  const parts = sel.raw.split(/\s+/).filter(Boolean);
  if (parts.length <= 1) {
    return matchSimpleSelector(node, sel);
  }

  const lastSel = parseSelector(parts[parts.length - 1]);
  if (!matchSimpleSelector(node, lastSel)) return false;

  let ancestorId = node.parent;
  let partIdx = parts.length - 2;
  while (partIdx >= 0 && ancestorId !== null) {
    const ancestor = nodes[ancestorId];
    if (ancestor && ancestor.kind === 'element') {
      const ancSel = parseSelector(parts[partIdx]);
      if (matchSimpleSelector(ancestor, ancSel)) {
        partIdx--;
      }
    }
    ancestorId = ancestor ? ancestor.parent : null;
  }
  return partIdx < 0;
}

function createDefaultStyle(parentStyle?: ComputedStyle): ComputedStyle {
  return {
    display: 'block',
    flexDirection: 'row',
    justifyContent: 'flex-start',
    alignItems: 'stretch',
    gap: 0,
    width: null,
    height: null,
    marginTop: 0,
    marginRight: 0,
    marginBottom: 0,
    marginLeft: 0,
    paddingTop: 0,
    paddingRight: 0,
    paddingBottom: 0,
    paddingLeft: 0,
    borderWidth: 0,
    borderColor: '#cbd5e1',
    borderRadius: 0,
    backgroundColor: 'transparent',
    color: parentStyle ? parentStyle.color : '#0f172a',
    fontSize: parentStyle ? parentStyle.fontSize : 14,
    fontWeight: parentStyle ? parentStyle.fontWeight : 400,
    lineHeight: parentStyle ? parentStyle.lineHeight : 1.45,
    textAlign: parentStyle ? parentStyle.textAlign : 'left',
  };
}

function applyDeclaration(style: ComputedStyle, prop: string, val: string) {
  switch (prop) {
    case 'display':
      if (val === 'block' || val === 'inline' || val === 'flex' || val === 'none') {
        style.display = val;
      }
      break;
    case 'flex-direction':
      if (val === 'row' || val === 'column') style.flexDirection = val;
      break;
    case 'justify-content':
      if (val === 'flex-start' || val === 'center' || val === 'space-between' || val === 'flex-end') {
        style.justifyContent = val;
      }
      break;
    case 'align-items':
      if (val === 'stretch' || val === 'flex-start' || val === 'center' || val === 'flex-end') {
        style.alignItems = val;
      }
      break;
    case 'gap': {
      const px = parseLengthPx(val, style.fontSize);
      if (px !== null) style.gap = px;
      break;
    }
    case 'width': {
      const px = parseLengthPx(val, style.fontSize);
      style.width = val === 'auto' ? null : px;
      break;
    }
    case 'height': {
      const px = parseLengthPx(val, style.fontSize);
      style.height = val === 'auto' ? null : px;
      break;
    }
    case 'margin': {
      const [t, r, b, l] = parseBoxEdges(val, style.fontSize);
      style.marginTop = t; style.marginRight = r; style.marginBottom = b; style.marginLeft = l;
      break;
    }
    case 'margin-top': style.marginTop = parseLengthPx(val, style.fontSize) ?? style.marginTop; break;
    case 'margin-right': style.marginRight = parseLengthPx(val, style.fontSize) ?? style.marginRight; break;
    case 'margin-bottom': style.marginBottom = parseLengthPx(val, style.fontSize) ?? style.marginBottom; break;
    case 'margin-left': style.marginLeft = parseLengthPx(val, style.fontSize) ?? style.marginLeft; break;
    case 'padding': {
      const [t, r, b, l] = parseBoxEdges(val, style.fontSize);
      style.paddingTop = t; style.paddingRight = r; style.paddingBottom = b; style.paddingLeft = l;
      break;
    }
    case 'padding-top': style.paddingTop = parseLengthPx(val, style.fontSize) ?? style.paddingTop; break;
    case 'padding-right': style.paddingRight = parseLengthPx(val, style.fontSize) ?? style.paddingRight; break;
    case 'padding-bottom': style.paddingBottom = parseLengthPx(val, style.fontSize) ?? style.paddingBottom; break;
    case 'padding-left': style.paddingLeft = parseLengthPx(val, style.fontSize) ?? style.paddingLeft; break;
    case 'border': {
      const parts = val.trim().split(/\s+/);
      if (val === 'none') {
        style.borderWidth = 0;
      } else {
        const w = parseLengthPx(parts[0] || '1px', style.fontSize);
        if (w !== null) style.borderWidth = w;
        const c = parts[2] || parts[1];
        if (c && c !== 'solid') style.borderColor = c;
      }
      break;
    }
    case 'border-color': style.borderColor = val; break;
    case 'border-width': style.borderWidth = parseLengthPx(val, style.fontSize) ?? style.borderWidth; break;
    case 'border-radius': style.borderRadius = parseLengthPx(val, style.fontSize) ?? style.borderRadius; break;
    case 'background':
    case 'background-color': style.backgroundColor = val; break;
    case 'color': style.color = val; break;
    case 'font-size': {
      const px = parseLengthPx(val, style.fontSize);
      if (px !== null && px > 0) style.fontSize = px;
      break;
    }
    case 'font-weight': {
      if (val === 'bold') style.fontWeight = 700;
      else if (val === 'normal') style.fontWeight = 400;
      else {
        const n = parseInt(val, 10);
        if (Number.isFinite(n)) style.fontWeight = n;
      }
      break;
    }
    case 'line-height': {
      const n = parseFloat(val);
      if (Number.isFinite(n) && n > 0) style.lineHeight = n;
      break;
    }
    case 'text-align':
      if (val === 'left' || val === 'center' || val === 'right') style.textAlign = val;
      break;
  }
}

export function computeStyles(
  nodes: DomNode[],
  authorCss: string
): {
  styles: Map<number, ComputedStyle>;
  matchedRules: Map<number, StyleMatch[]>;
  rules: CssRule[];
} {
  const uaRules = parseCss(USER_AGENT_CSS);
  const authorRules = parseCss(authorCss).map((r, idx) => ({ ...r, order: uaRules.length + idx }));
  const allRules = [...uaRules, ...authorRules];
  const styles = new Map<number, ComputedStyle>();
  const matchedRules = new Map<number, StyleMatch[]>();

  const walk = (nodeId: number, parentStyle?: ComputedStyle) => {
    const node = nodes[nodeId];
    if (!node) return;
    const style = createDefaultStyle(parentStyle);

    if (node.kind === 'element') {
      const candidates: Array<{
        important: boolean;
        spec: Specificity;
        order: number;
        decl: CssDeclaration;
        selector: string;
      }> = [];

      for (const rule of allRules) {
        for (const sel of rule.selectors) {
          if (matchSelector(nodes, nodeId, sel)) {
            for (const decl of rule.declarations) {
              candidates.push({
                important: decl.important,
                spec: sel.specificity,
                order: rule.order,
                decl,
                selector: sel.raw,
              });
            }
          }
        }
      }

      // Inline style attribute gets highest author specificity
      const inline = getAttr(node, 'style');
      if (inline) {
        for (const decl of inline.split(';')) {
          const colon = decl.indexOf(':');
          if (colon === -1) continue;
          const property = decl.slice(0, colon).trim().toLowerCase();
          const value = decl.slice(colon + 1).trim();
          if (property && value) {
            candidates.push({
              important: value.endsWith('!important'),
              spec: [100, 0, 0],
              order: 100000,
              decl: { property, value: value.replace(/!important$/, '').trim(), important: value.endsWith('!important') },
              selector: 'inline style=""',
            });
          }
        }
      }

      candidates.sort((a, b) => {
        if (a.important !== b.important) return a.important ? 1 : -1;
        const specCmp = compareSpecificity(a.spec, b.spec);
        if (specCmp !== 0) return specCmp;
        return a.order - b.order;
      });

      const trace: StyleMatch[] = [];
      for (const c of candidates) {
        applyDeclaration(style, c.decl.property, c.decl.value);
        trace.push({
          selector: c.selector,
          specificity: c.spec,
          property: c.decl.property,
          value: c.decl.value,
          important: c.important,
        });
      }
      matchedRules.set(nodeId, trace);
    }

    styles.set(nodeId, style);
    for (const cid of node.children) {
      walk(cid, style);
    }
  };

  walk(0);
  return { styles, matchedRules, rules: authorRules };
}
