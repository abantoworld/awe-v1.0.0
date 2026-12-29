#![no_std]
//! Pure no_std JavaScript Bytecode VM, Lexer, and DOM/Fetch Host Bridge.
//!
//! Current scope: lexical tokenization, stack-based bytecode VM (`f64`, `bool`,
//! `null`, `undefined`, `String`, arrays), control flow jumps, and host callbacks.
//! Remaining gap: full ES2023 grammar, closures, prototypes, async/await, and GC.

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub mod es_core;
pub mod es2023_runtime;
pub mod es2022_builtins;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<Value>),
}

impl Value {
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Undefined | Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) => *n != 0.0 && !n.is_nan(),
            Value::Str(s) => !s.is_empty(),
            Value::Array(_) => true,
        }
    }

    pub fn to_display_string(&self) -> String {
        match self {
            Value::Undefined => "undefined".to_string(),
            Value::Null => "null".to_string(),
            Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Value::Number(n) => format!("{}", n),
            Value::Str(s) => s.clone(),
            Value::Array(items) => {
                let inner: Vec<String> = items.iter().map(|v| v.to_display_string()).collect();
                format!("[{}]", inner.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum OpCode {
    PushConst(usize),
    LoadLocal(usize),
    StoreLocal(usize),
    BuildArray(usize),
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Not,
    Jump(usize),
    JumpIfFalse(usize),
    CallPrint,
    CallHost(String, usize), // e.g., ("document.setText", 2)
    Halt,
}

pub trait JsHostBridge {
    fn invoke(&mut self, name: &str, args: &[Value]) -> Result<Value, &'static str>;
}

pub struct NullHostBridge;
impl JsHostBridge for NullHostBridge {
    fn invoke(&mut self, _name: &str, _args: &[Value]) -> Result<Value, &'static str> {
        Err("host function not registered")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsToken {
    Ident(String),
    Number(String),
    Str(String),
    Punct(char),
    Op(String),
}

pub fn tokenize_js(src: &str) -> Vec<JsToken> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            out.push(JsToken::Str(src[start..i].to_string()));
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            out.push(JsToken::Number(src[start..i].to_string()));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') {
                i += 1;
            }
            out.push(JsToken::Ident(src[start..i].to_string()));
            continue;
        }
        if matches!(b, b'(' | b')' | b'{' | b'}' | b'[' | b']' | b';' | b',' | b'.' | b':') {
            out.push(JsToken::Punct(b as char));
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b'=' | b'!' | b'<' | b'>' | b'&' | b'|') && i - start < 3 {
            i += 1;
        }
        out.push(JsToken::Op(src[start..i].to_string()));
    }
    out
}

pub struct Vm {
    pub constants: Vec<Value>,
    pub locals: Vec<Value>,
    pub stack: Vec<Value>,
    pub output: Vec<String>,
    pub step_limit: usize,
    pub max_stack_depth: usize,
    pub max_array_len: usize,
}

impl Vm {
    pub fn new(constants: Vec<Value>, local_count: usize) -> Self {
        Self {
            constants,
            locals: vec![Value::Undefined; local_count.min(1024)],
            stack: Vec::with_capacity(64),
            output: Vec::new(),
            step_limit: 100_000,
            max_stack_depth: 512,
            max_array_len: 4_096,
        }
    }

    pub fn run(&mut self, code: &[OpCode]) -> Result<Value, &'static str> {
        let mut bridge = NullHostBridge;
        self.run_with_host(code, &mut bridge)
    }

    pub fn run_with_host<H: JsHostBridge>(&mut self, code: &[OpCode], host: &mut H) -> Result<Value, &'static str> {
        let mut ip = 0usize;
        let mut steps = 0usize;
        while ip < code.len() {
            steps += 1;
            if steps > self.step_limit {
                return Err("JS step limit exceeded");
            }
            match &code[ip] {
                OpCode::PushConst(idx) => {
                    if self.stack.len() >= self.max_stack_depth {
                        return Err("JS stack depth limit exceeded");
                    }
                    let v = self.constants.get(*idx).cloned().ok_or("const OOB")?;
                    self.stack.push(v);
                }
                OpCode::LoadLocal(slot) => {
                    if self.stack.len() >= self.max_stack_depth {
                        return Err("JS stack depth limit exceeded");
                    }
                    let v = self.locals.get(*slot).cloned().unwrap_or(Value::Undefined);
                    self.stack.push(v);
                }
                OpCode::StoreLocal(slot) => {
                    let v = self.stack.pop().ok_or("stack underflow")?;
                    if *slot >= self.locals.len() {
                        return Err("local OOB");
                    }
                    self.locals[*slot] = v;
                }
                OpCode::BuildArray(n) => {
                    if *n > self.max_array_len {
                        return Err("JS array length limit exceeded");
                    }
                    let mut items = Vec::with_capacity(*n);
                    for _ in 0..*n {
                        items.push(self.stack.pop().ok_or("array underflow")?);
                    }
                    items.reverse();
                    self.stack.push(Value::Array(items));
                }
                OpCode::Add => {
                    let b = self.stack.pop().ok_or("underflow")?;
                    let a = self.stack.pop().ok_or("underflow")?;
                    match (a, b) {
                        (Value::Number(x), Value::Number(y)) => self.stack.push(Value::Number(x + y)),
                        (x, y) => self.stack.push(Value::Str(format!("{}{}", x.to_display_string(), y.to_display_string()))),
                    }
                }
                OpCode::Sub => self.bin_num(|a, b| a - b)?,
                OpCode::Mul => self.bin_num(|a, b| a * b)?,
                OpCode::Div => self.bin_num(|a, b| a / b)?,
                OpCode::Rem => self.bin_num(|a, b| a % b)?,
                OpCode::Eq => {
                    let b = self.stack.pop().ok_or("underflow")?;
                    let a = self.stack.pop().ok_or("underflow")?;
                    self.stack.push(Value::Bool(a == b));
                }
                OpCode::Neq => {
                    let b = self.stack.pop().ok_or("underflow")?;
                    let a = self.stack.pop().ok_or("underflow")?;
                    self.stack.push(Value::Bool(a != b));
                }
                OpCode::Lt => self.bin_cmp(|a, b| a < b)?,
                OpCode::Le => self.bin_cmp(|a, b| a <= b)?,
                OpCode::Gt => self.bin_cmp(|a, b| a > b)?,
                OpCode::Ge => self.bin_cmp(|a, b| a >= b)?,
                OpCode::Not => {
                    let a = self.stack.pop().ok_or("underflow")?;
                    self.stack.push(Value::Bool(!a.is_truthy()));
                }
                OpCode::Jump(target) => {
                    ip = *target;
                    continue;
                }
                OpCode::JumpIfFalse(target) => {
                    let cond = self.stack.pop().ok_or("underflow")?;
                    if !cond.is_truthy() {
                        ip = *target;
                        continue;
                    }
                }
                OpCode::CallPrint => {
                    if let Some(v) = self.stack.pop() {
                        self.output.push(v.to_display_string());
                    }
                }
                OpCode::CallHost(name, argc) => {
                    let mut args = Vec::with_capacity(*argc);
                    for _ in 0..*argc {
                        args.push(self.stack.pop().ok_or("host arg underflow")?);
                    }
                    args.reverse();
                    let ret = host.invoke(name, &args)?;
                    self.stack.push(ret);
                }
                OpCode::Halt => break,
            }
            ip += 1;
        }
        Ok(self.stack.pop().unwrap_or(Value::Undefined))
    }

    fn pop_num(&mut self) -> Result<f64, &'static str> {
        match self.stack.pop() {
            Some(Value::Number(n)) => Ok(n),
            _ => Err("expected number"),
        }
    }

    fn bin_num<F: FnOnce(f64, f64) -> f64>(&mut self, op: F) -> Result<(), &'static str> {
        let b = self.pop_num()?;
        let a = self.pop_num()?;
        self.stack.push(Value::Number(op(a, b)));
        Ok(())
    }

    fn bin_cmp<F: FnOnce(f64, f64) -> bool>(&mut self, op: F) -> Result<(), &'static str> {
        let b = self.pop_num()?;
        let a = self.pop_num()?;
        self.stack.push(Value::Bool(op(a, b)));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_arithmetic_and_lexer() {
        let toks = tokenize_js("let x = 12 + 30;");
        assert!(!toks.is_empty());
        let mut vm = Vm::new(vec![Value::Number(12.0), Value::Number(30.0)], 1);
        let res = vm.run(&[OpCode::PushConst(0), OpCode::PushConst(1), OpCode::Add, OpCode::Halt]).unwrap();
        assert_eq!(res, Value::Number(42.0));
    }
}
