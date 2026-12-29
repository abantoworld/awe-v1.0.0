import type { RustSourceFile } from './rustSources';
import jsLib from '../../abanto-web-engine/crates/abanto-js/src/lib.rs?raw';
import wasmLib from '../../abanto-web-engine/crates/abanto-wasm/src/lib.rs?raw';
import netLib from '../../abanto-web-engine/crates/abanto-net/src/lib.rs?raw';
import runtimeLib from '../../abanto-web-engine/crates/abanto-runtime/src/lib.rs?raw';
import mediaLib from '../../abanto-web-engine/crates/abanto-media/src/lib.rs?raw';
import sdkLib from '../../abanto-web-engine/crates/abanto-sdk/src/lib.rs?raw';

export const RUST_WORKSPACE_FILES_EXTENDED: RustSourceFile[] = [
  {
    id: 'js-lib',
    crateName: 'abanto-js',
    path: 'crates/abanto-js/src/lib.rs',
    subsystem: 'js',
    description: 'no_std JS lexer, bytecode VM, arrays, step limit, JsHostBridge & unit tests.',
    code: jsLib,
  },
  {
    id: 'wasm-lib',
    crateName: 'abanto-wasm',
    path: 'crates/abanto-wasm/src/lib.rs',
    subsystem: 'wasm',
    description: 'no_std WASM binary section decoder, LEB128, stack VM & Web API import hook.',
    code: wasmLib,
  },
  {
    id: 'net-lib',
    crateName: 'abanto-net',
    path: 'crates/abanto-net/src/lib.rs',
    subsystem: 'net',
    description: 'HTTP/1.1, HTTP/2 frame codec, QUIC varint, TLS 1.3 record header, Cookies, CORS & WS.',
    code: netLib,
  },
  {
    id: 'runtime-lib',
    crateName: 'abanto-runtime',
    path: 'crates/abanto-runtime/src/lib.rs',
    subsystem: 'eventloop',
    description: 'Event Loop, timers, microtasks, OriginStorage, Same-Origin & CSP checks.',
    code: runtimeLib,
  },
  {
    id: 'media-lib',
    crateName: 'abanto-media',
    path: 'crates/abanto-media/src/lib.rs',
    subsystem: 'media',
    description: 'BMP 24-bit, PNG IHDR+CRC32, WAV parser, and DRM/EME licensing gate.',
    code: mediaLib,
  },
  {
    id: 'sdk-lib',
    crateName: 'abanto-sdk',
    path: 'crates/abanto-sdk/src/lib.rs',
    subsystem: 'sdk',
    description: 'Integrated BrowserEngine + stable #[repr(C)] ABI + end-to-end integration test.',
    code: sdkLib,
  },
];
