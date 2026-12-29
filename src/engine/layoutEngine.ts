// ABANTO Layout Engine & DisplayList Builder (Block + Flex + Box Model)

import type { DomNode } from './htmlParser';
import { getTextContent } from './htmlParser';
import type { ComputedStyle } from './cssEngine';

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface LayoutBox {
  nodeId: number;
  tagName: string;
  rect: Rect; // border box
  contentRect: Rect;
  style: ComputedStyle;
  textLines: string[];
  children: LayoutBox[];
}

export type DisplayCommand =
  | { kind: 'fillRect'; rect: Rect; color: string; radius: number; nodeId: number }
  | { kind: 'strokeRect'; rect: Rect; color: string; width: number; radius: number; nodeId: number }
  | { kind: 'drawText'; x: number; y: number; text: string; color: string; fontSize: number; fontWeight: number; nodeId: number };

function estimateTextWidth(text: string, fontSize: number): number {
  return text.length * fontSize * 0.56;
}

function wrapText(text: string, maxWidth: number, fontSize: number): string[] {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (!normalized) return [];
  if (maxWidth <= fontSize * 2) return [normalized];

  const words = normalized.split(' ');
  const lines: string[] = [];
  let current = '';

  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (estimateTextWidth(candidate, fontSize) <= maxWidth || !current) {
      current = candidate;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

function hasElementChildren(nodes: DomNode[], node: DomNode): boolean {
  return node.children.some((cid) => nodes[cid]?.kind === 'element');
}

export function computeLayout(
  nodes: DomNode[],
  styles: Map<number, ComputedStyle>,
  viewportWidth: number
): LayoutBox {
  const layoutNode = (nodeId: number, x: number, y: number, availableWidth: number): LayoutBox | null => {
    const node = nodes[nodeId];
    if (!node) return null;
    const style = styles.get(nodeId);
    if (!style || style.display === 'none') return null;

    if (node.kind === 'comment' || node.kind === 'doctype') return null;

    const border = style.borderWidth;
    const marginL = style.marginLeft;
    const marginR = style.marginRight;
    const marginT = style.marginTop;
    const marginB = style.marginBottom;

    const boxX = x + marginL;
    const boxY = y + marginT;
    const outerWidth =
      style.width !== null
        ? style.width
        : Math.max(40, availableWidth - marginL - marginR);
    const contentWidth = Math.max(
      20,
      outerWidth - style.paddingLeft - style.paddingRight - border * 2
    );
    const contentX = boxX + border + style.paddingLeft;
    const contentY = boxY + border + style.paddingTop;

    const children: LayoutBox[] = [];
    let textLines: string[] = [];
    let contentHeight = 0;

    if (node.kind === 'document') {
      let curY = contentY;
      for (const cid of node.children) {
        const childBox = layoutNode(cid, contentX, curY, contentWidth);
        if (childBox) {
          children.push(childBox);
          curY = childBox.rect.y + childBox.rect.height + childBox.style.marginBottom;
        }
      }
      contentHeight = Math.max(120, curY - contentY);
    } else if (node.kind === 'element') {
      if (style.display === 'flex' && style.flexDirection === 'row') {
        const elementChildren = node.children.filter((cid) => {
          const cn = nodes[cid];
          const cs = styles.get(cid);
          return cn && cn.kind === 'element' && cs && cs.display !== 'none';
        });
        const count = Math.max(1, elementChildren.length);
        const totalGap = style.gap * Math.max(0, count - 1);
        const flexItemW = Math.max(40, (contentWidth - totalGap) / count);

        let curX = contentX;
        let maxRowH = 0;
        for (const cid of elementChildren) {
          const cs = styles.get(cid)!;
          const itemW = cs.width !== null ? cs.width : flexItemW;
          const childBox = layoutNode(cid, curX, contentY, itemW);
          if (childBox) {
            children.push(childBox);
            curX += childBox.rect.width + childBox.style.marginLeft + childBox.style.marginRight + style.gap;
            maxRowH = Math.max(maxRowH, childBox.rect.height + childBox.style.marginTop + childBox.style.marginBottom);
          }
        }
        contentHeight = maxRowH;
      } else if (hasElementChildren(nodes, node)) {
        let curY = contentY;
        const gap = style.display === 'flex' ? style.gap : 0;
        for (let i = 0; i < node.children.length; i++) {
          const cid = node.children[i];
          const cn = nodes[cid];
          if (!cn) continue;
          if (cn.kind === 'text') {
            const txt = cn.text.trim();
            if (!txt) continue;
            const lines = wrapText(txt, contentWidth, style.fontSize);
            const lineH = style.fontSize * style.lineHeight;
            children.push({
              nodeId: cid,
              tagName: '#text',
              rect: { x: contentX, y: curY, width: contentWidth, height: lines.length * lineH },
              contentRect: { x: contentX, y: curY, width: contentWidth, height: lines.length * lineH },
              style,
              textLines: lines,
              children: [],
            });
            curY += lines.length * lineH + gap;
            continue;
          }
          const childBox = layoutNode(cid, contentX, curY, contentWidth);
          if (childBox) {
            children.push(childBox);
            curY = childBox.rect.y + childBox.rect.height + childBox.style.marginBottom + gap;
          }
        }
        contentHeight = Math.max(0, curY - contentY - (children.length > 0 ? gap : 0));
      } else {
        const rawText = getTextContent(nodes, nodeId);
        textLines = wrapText(rawText, contentWidth, style.fontSize);
        contentHeight = textLines.length * style.fontSize * style.lineHeight;
      }
    }

    const totalContentH = style.height !== null ? Math.max(0, style.height - style.paddingTop - style.paddingBottom - border * 2) : contentHeight;
    const totalBoxH = totalContentH + style.paddingTop + style.paddingBottom + border * 2;
    void marginB;

    return {
      nodeId,
      tagName: node.kind === 'document' ? '#document' : node.tagName || '#text',
      rect: { x: boxX, y: boxY, width: outerWidth, height: totalBoxH },
      contentRect: { x: contentX, y: contentY, width: contentWidth, height: totalContentH },
      style,
      textLines,
      children,
    };
  };

  return (
    layoutNode(0, 0, 0, viewportWidth) || {
      nodeId: 0,
      tagName: '#document',
      rect: { x: 0, y: 0, width: viewportWidth, height: 120 },
      contentRect: { x: 0, y: 0, width: viewportWidth, height: 120 },
      style: styles.get(0)!,
      textLines: [],
      children: [],
    }
  );
}

export function buildDisplayList(root: LayoutBox): DisplayCommand[] {
  const cmds: DisplayCommand[] = [];

  const emit = (box: LayoutBox) => {
    if (box.style.backgroundColor && box.style.backgroundColor !== 'transparent') {
      cmds.push({
        kind: 'fillRect',
        rect: box.rect,
        color: box.style.backgroundColor,
        radius: box.style.borderRadius,
        nodeId: box.nodeId,
      });
    }
    if (box.style.borderWidth > 0) {
      cmds.push({
        kind: 'strokeRect',
        rect: box.rect,
        color: box.style.borderColor,
        width: box.style.borderWidth,
        radius: box.style.borderRadius,
        nodeId: box.nodeId,
      });
    }
    if (box.textLines.length > 0) {
      const lineH = box.style.fontSize * box.style.lineHeight;
      box.textLines.forEach((line, idx) => {
        let tx = box.contentRect.x;
        const estW = estimateTextWidth(line, box.style.fontSize);
        if (box.style.textAlign === 'center') {
          tx = box.contentRect.x + Math.max(0, (box.contentRect.width - estW) / 2);
        } else if (box.style.textAlign === 'right') {
          tx = box.contentRect.x + Math.max(0, box.contentRect.width - estW);
        }
        cmds.push({
          kind: 'drawText',
          x: tx,
          y: box.contentRect.y + idx * lineH + box.style.fontSize,
          text: line,
          color: box.style.color,
          fontSize: box.style.fontSize,
          fontWeight: box.style.fontWeight,
          nodeId: box.nodeId,
        });
      });
    }
    for (const child of box.children) {
      emit(child);
    }
  };

  emit(root);
  return cmds;
}

export function flattenLayoutBoxes(root: LayoutBox, depth = 0): Array<{ box: LayoutBox; depth: number }> {
  const out: Array<{ box: LayoutBox; depth: number }> = [];
  if (root.tagName !== '#document') {
    out.push({ box: root, depth });
  }
  for (const child of root.children) {
    out.push(...flattenLayoutBoxes(child, root.tagName === '#document' ? depth : depth + 1));
  }
  return out;
}
