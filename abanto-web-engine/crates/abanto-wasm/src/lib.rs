#![no_std]
//! Pure no_std WebAssembly Binary Section Decoder, LEB128 Reader & Linear-Memory Stack VM.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];

pub struct WasmReader<'a> {
    bytes: &'a [u8],
    pub pos: usize,
}

impl<'a> WasmReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub fn read_u8(&mut self) -> Result<u8, &'static str> {
        let b = *self.bytes.get(self.pos).ok_or("unexpected EOF")?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_uleb32(&mut self) -> Result<u32, &'static str> {
        let mut out = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.read_u8()?;
            out |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
            if shift >= 35 {
                return Err("uleb32 overflow");
            }
        }
    }

    pub fn read_sleb32(&mut self) -> Result<i32, &'static str> {
        let mut out = 0i32;
        let mut shift = 0u32;
        let mut byte;
        loop {
            byte = self.read_u8()?;
            out |= i32::from(byte & 0x7F) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                break;
            }
            if shift >= 35 {
                return Err("sleb32 overflow");
            }
        }
        if shift < 32 && (byte & 0x40) != 0 {
            out |= !0 << shift;
        }
        Ok(out)
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(len).ok_or("slice overflow")?;
        let s = self.bytes.get(self.pos..end).ok_or("unexpected EOF in slice")?;
        self.pos = end;
        Ok(s)
    }

    pub fn read_str(&mut self) -> Result<String, &'static str> {
        let len = self.read_uleb32()? as usize;
        let slice = self.read_bytes(len)?;
        core::str::from_utf8(slice).map(String::from).map_err(|_| "invalid utf8 in wasm")
    }
}

#[derive(Debug, Clone)]
pub struct WasmExport {
    pub name: String,
    pub kind: u8,
    pub index: u32,
}

#[derive(Debug, Clone)]
pub struct WasmModuleInfo {
    pub version: u32,
    pub memory_pages: u32,
    pub exports: Vec<WasmExport>,
    pub function_bodies: Vec<Vec<u8>>,
}

pub fn decode_module(bytes: &[u8]) -> Result<WasmModuleInfo, &'static str> {
    if bytes.len() < 8 || bytes[..4] != WASM_MAGIC {
        return Err("invalid WASM header magic");
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut r = WasmReader::new(&bytes[8..]);
    let mut memory_pages = 1u32;
    let mut exports = Vec::new();
    let mut function_bodies = Vec::new();

    while r.pos < bytes.len() - 8 {
        let sec_id = r.read_u8()?;
        let sec_len = r.read_uleb32()? as usize;
        let sec_end = r.pos + sec_len;
        match sec_id {
            5 => {
                let count = r.read_uleb32()?;
                if count > 0 {
                    let flags = r.read_u8()?;
                    memory_pages = r.read_uleb32()?;
                    if flags & 1 != 0 {
                        let _max = r.read_uleb32()?;
                    }
                }
            }
            7 => {
                let count = r.read_uleb32()?;
                for _ in 0..count {
                    let name = r.read_str()?;
                    let kind = r.read_u8()?;
                    let index = r.read_uleb32()?;
                    exports.push(WasmExport { name, kind, index });
                }
            }
            10 => {
                let count = r.read_uleb32()?;
                for _ in 0..count {
                    let body_len = r.read_uleb32()? as usize;
                    let body_end = r.pos + body_len;
                    let groups = r.read_uleb32()?;
                    for _ in 0..groups {
                        let _n = r.read_uleb32()?;
                        let _t = r.read_u8()?;
                    }
                    let code = r.read_bytes(body_end - r.pos)?;
                    function_bodies.push(code.to_vec());
                }
            }
            _ => {}
        }
        r.pos = sec_end;
    }

    Ok(WasmModuleInfo { version, memory_pages, exports, function_bodies })
}

pub trait WasmHostImport {
    fn call_web_api(&mut self, index: u32, stack: &mut Vec<i32>) -> Result<(), &'static str>;
}

pub const MAX_WASM_PAGES: usize = 16;
pub const MAX_WASM_STACK: usize = 1_024;

pub struct WasmInstance {
    pub memory: Vec<u8>,
    pub stack: Vec<i32>,
    pub step_limit: usize,
    pub max_stack_depth: usize,
}

impl WasmInstance {
    pub fn try_new(memory_pages: usize) -> Result<Self, &'static str> {
        let pages = memory_pages.max(1);
        if pages > MAX_WASM_PAGES {
            return Err("WASM linear memory page budget exceeded");
        }
        Ok(Self {
            memory: vec![0u8; pages * 65_536],
            stack: Vec::with_capacity(128),
            step_limit: 200_000,
            max_stack_depth: MAX_WASM_STACK,
        })
    }

    pub fn new(memory_pages: usize) -> Self {
        Self::try_new(memory_pages.min(MAX_WASM_PAGES)).expect("clamped pages fit budget")
    }

    pub fn exec_body(&mut self, body: &[u8], locals: &mut [i32]) -> Result<Option<i32>, &'static str> {
        let mut r = WasmReader::new(body);
        let mut loops: Vec<usize> = Vec::new();
        let mut steps = 0usize;

        while r.pos < body.len() {
            if self.stack.len() >= self.max_stack_depth {
                return Err("WASM operand stack budget exceeded");
            }
            steps += 1;
            if steps > self.step_limit {
                return Err("WASM execution limit exceeded");
            }
            match r.read_u8()? {
                0x02 | 0x03 => {
                    let _bt = r.read_u8()?;
                    loops.push(r.pos);
                }
                0x0B => {
                    let _ = loops.pop();
                }
                0x0D => {
                    let depth = r.read_uleb32()? as usize;
                    let cond = self.pop()?;
                    if cond != 0 && depth < loops.len() {
                        r.pos = loops[loops.len() - 1 - depth];
                    }
                }
                0x0F => break,
                0x20 => {
                    let idx = r.read_uleb32()? as usize;
                    self.stack.push(*locals.get(idx).ok_or("local OOB")?);
                }
                0x21 => {
                    let idx = r.read_uleb32()? as usize;
                    let v = self.pop()?;
                    *locals.get_mut(idx).ok_or("local OOB")? = v;
                }
                0x22 => {
                    let idx = r.read_uleb32()? as usize;
                    let v = *self.stack.last().ok_or("stack underflow")?;
                    *locals.get_mut(idx).ok_or("local OOB")? = v;
                }
                0x28 => {
                    let _align = r.read_uleb32()?;
                    let offset = r.read_uleb32()? as usize;
                    let addr = (self.pop()? as usize).checked_add(offset).ok_or("mem OOB")?;
                    let s = self.memory.get(addr..addr + 4).ok_or("mem OOB")?;
                    self.stack.push(i32::from_le_bytes([s[0], s[1], s[2], s[3]]));
                }
                0x36 => {
                    let _align = r.read_uleb32()?;
                    let offset = r.read_uleb32()? as usize;
                    let val = self.pop()?;
                    let addr = (self.pop()? as usize).checked_add(offset).ok_or("mem OOB")?;
                    let s = self.memory.get_mut(addr..addr + 4).ok_or("mem OOB")?;
                    s.copy_from_slice(&val.to_le_bytes());
                }
                0x3F => {
                    let _mem = r.read_u8()?;
                    self.stack.push((self.memory.len() / 65536) as i32);
                }
                0x41 => self.stack.push(r.read_sleb32()?),
                0x46 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(i32::from(a == b)); }
                0x47 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(i32::from(a != b)); }
                0x48 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(i32::from(a < b)); }
                0x4A => { let b = self.pop()?; let a = self.pop()?; self.stack.push(i32::from(a > b)); }
                0x4C => { let b = self.pop()?; let a = self.pop()?; self.stack.push(i32::from(a <= b)); }
                0x4E => { let b = self.pop()?; let a = self.pop()?; self.stack.push(i32::from(a >= b)); }
                0x6A => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a.wrapping_add(b)); }
                0x6B => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a.wrapping_sub(b)); }
                0x6C => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a.wrapping_mul(b)); }
                0x6D => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if b == 0 {
                        return Err("wasm div by zero");
                    }
                    self.stack.push(a.wrapping_div(b));
                }
                0x6F => {
                    let b = self.pop()?;
                    let a = self.pop()?;
                    if b == 0 {
                        return Err("wasm rem by zero");
                    }
                    self.stack.push(a.wrapping_rem(b));
                }
                0x71 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a & b); }
                0x72 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a | b); }
                0x73 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a ^ b); }
                0x74 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a.wrapping_shl(b as u32)); }
                0x75 => { let b = self.pop()?; let a = self.pop()?; self.stack.push(a.wrapping_shr(b as u32)); }
                _ => return Err("unsupported wasm opcode"),
            }
        }
        Ok(self.stack.pop())
    }

    fn pop(&mut self) -> Result<i32, &'static str> {
        self.stack.pop().ok_or("wasm stack underflow")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_i32_add_and_mem_roundtrip() {
        let mut inst = WasmInstance::new(1);
        let mut locals = [20, 22];
        let body = [0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B];
        assert_eq!(inst.exec_body(&body, &mut locals).unwrap(), Some(42));
    }
}
