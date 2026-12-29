import workspaceCargo from '../../abanto-web-engine/Cargo.toml?raw';
import halLib from '../../abanto-web-engine/crates/abanto-kernel-hal/src/lib.rs?raw';
import htmlLib from '../../abanto-web-engine/crates/abanto-html/src/lib.rs?raw';
import cssLib from '../../abanto-web-engine/crates/abanto-css/src/lib.rs?raw';
import layoutLib from '../../abanto-web-engine/crates/abanto-layout/src/lib.rs?raw';
import renderLib from '../../abanto-web-engine/crates/abanto-render/src/lib.rs?raw';

export interface RustSourceFile {
  id: string;
  crateName: string;
  path: string;
  subsystem: string;
  description: string;
  code: string;
}

export const RUST_WORKSPACE_FILES: RustSourceFile[] = [
  {
    id: 'workspace-cargo',
    crateName: 'workspace',
    path: 'Cargo.toml',
    subsystem: 'overview',
    description: 'Pure no_std Cargo workspace manifest with all 11 crates.',
    code: workspaceCargo,
  },
  {
    id: 'hal-lib',
    crateName: 'abanto-kernel-hal',
    path: 'crates/abanto-kernel-hal/src/lib.rs',
    subsystem: 'overview',
    description: 'Kernel-independent HAL traits + DRM licensing boundary + unit tests.',
    code: halLib,
  },
  {
    id: 'html-lib',
    crateName: 'abanto-html',
    path: 'crates/abanto-html/src/lib.rs',
    subsystem: 'html',
    description: 'Arena-indexed HTML5 tokenizer, raw-text script/style, DOM queries & unit tests.',
    code: htmlLib,
  },
  {
    id: 'css-lib',
    crateName: 'abanto-css',
    path: 'crates/abanto-css/src/lib.rs',
    subsystem: 'css',
    description: 'CSS3 descendant selectors, --var resolution, cascade & computed styles.',
    code: cssLib,
  },
  {
    id: 'layout-lib',
    crateName: 'abanto-layout',
    path: 'crates/abanto-layout/src/lib.rs',
    subsystem: 'layout',
    description: 'Block & Flex layout solver integrated with DOM+CSS, hit_test & unit tests.',
    code: layoutLib,
  },
  {
    id: 'render-lib',
    crateName: 'abanto-render',
    path: 'crates/abanto-render/src/lib.rs',
    subsystem: 'render',
    description: 'DisplayList builder, software ARGB8888 compositor, alpha blending & dirty rects.',
    code: renderLib,
  },
];
