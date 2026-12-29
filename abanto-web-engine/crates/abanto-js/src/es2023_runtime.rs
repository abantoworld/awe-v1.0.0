//! Phase 4 ES2023 Runtime Integration (`#![no_std]` + `alloc`):
//! - `DomBridge` trait binding JS execution directly to DOM & console APIs
//! - `AsyncMicrotaskQueue` driving `PromiseRecord` continuations & async/await resumption
//! - `TryCatchStack` structured exception unwinding (`try` / `catch` / `finally`)
//! - `ClassDescriptor` constructor/prototype inheritance builder over `GcHeap`
//! - Pure `no_std` array functional helpers (`array_map`, `array_filter`, `array_reduce`)

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::Value;
use crate::es_core::{GcHeap, GcId, PromiseRecord, PromiseState, VmOutcome};

/// Host-supplied DOM & Web API bridge invoked by JavaScript code.
pub trait DomBridge {
    fn query_selector(&self, selector: &str) -> Option<usize>;
    fn get_text_content(&self, node_id: usize) -> Option<String>;
    fn set_text_content(&mut self, node_id: usize, text: &str) -> bool;
    fn set_attribute(&mut self, node_id: usize, name: &str, value: &str) -> bool;
    fn console_log(&mut self, message: &str);
}

#[derive(Debug, Clone)]
pub struct TryCatchFrame {
    pub catch_ip: usize,
    pub finally_ip: Option<usize>,
    pub active_error: Option<Value>,
}

/// Manages structured `try / catch / finally` exception unwinding inside the VM.
pub struct TryCatchStack {
    frames: Vec<TryCatchFrame>,
    max_depth: usize,
}

impl Default for TryCatchStack {
    fn default() -> Self {
        Self::new()
    }
}

impl TryCatchStack {
    pub fn new() -> Self {
        Self { frames: Vec::new(), max_depth: 128 }
    }

    pub fn try_enter_try(&mut self, catch_ip: usize, finally_ip: Option<usize>) -> Result<(), &'static str> {
        if self.frames.len() >= self.max_depth {
            return Err("JS try/catch depth limit exceeded");
        }
        self.frames.push(TryCatchFrame {
            catch_ip,
            finally_ip,
            active_error: None,
        });
        Ok(())
    }

    pub fn enter_try(&mut self, catch_ip: usize, finally_ip: Option<usize>) {
        let _ = self.try_enter_try(catch_ip, finally_ip);
    }

    pub fn exit_try(&mut self) -> Option<usize> {
        self.frames.pop().and_then(|f| f.finally_ip)
    }

    /// Unwinds to the nearest handler frame and returns `(target_ip, error_value)`.
    pub fn throw(&mut self, err: Value) -> Option<(usize, Value)> {
        while let Some(frame) = self.frames.last_mut() {
            if frame.active_error.is_none() {
                frame.active_error = Some(err.clone());
                return Some((frame.catch_ip, err));
            }
            if let Some(fin) = frame.finally_ip {
                self.frames.pop();
                return Some((fin, err));
            }
            self.frames.pop();
        }
        None
    }

    pub fn depth(&self) -> usize {
        self.frames.len()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AsyncContinuation {
    pub task_id: usize,
    pub resumed_with: VmOutcome,
}

/// Bounded JS call-frame recursion depth tracker.
#[derive(Debug, Clone, Copy)]
pub struct CallStackGuard {
    pub depth: usize,
    pub max_depth: usize,
}

impl Default for CallStackGuard {
    fn default() -> Self {
        Self::new(64)
    }
}

impl CallStackGuard {
    pub const fn new(max_depth: usize) -> Self {
        Self { depth: 0, max_depth }
    }

    pub fn enter(&mut self) -> Result<usize, &'static str> {
        if self.depth >= self.max_depth {
            return Err("JS max recursion depth exceeded");
        }
        self.depth += 1;
        Ok(self.depth)
    }

    pub fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

/// Deterministic FIFO microtask queue for Promise `.then`/`.catch` and `async`/`await`.
pub struct AsyncMicrotaskQueue {
    ready: Vec<AsyncContinuation>,
    max_ticks_per_drain: usize,
    max_queued: usize,
}

impl Default for AsyncMicrotaskQueue {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl AsyncMicrotaskQueue {
    pub fn new(max_ticks_per_drain: usize) -> Self {
        Self {
            ready: Vec::new(),
            max_ticks_per_drain: max_ticks_per_drain.max(1),
            max_queued: 2_048,
        }
    }

    pub fn settle_promise(&mut self, promise: &mut PromiseRecord, outcome: VmOutcome) -> usize {
        let handlers = match &outcome {
            VmOutcome::Ok(v) => promise.resolve(v.clone()),
            VmOutcome::Throw(e) => promise.reject(e.clone()),
        };
        let mut pushed = 0usize;
        for task_id in handlers {
            if self.ready.len() >= self.max_queued {
                break;
            }
            self.ready.push(AsyncContinuation {
                task_id,
                resumed_with: outcome.clone(),
            });
            pushed += 1;
        }
        pushed
    }

    pub fn drain<F>(&mut self, mut handler: F) -> usize
    where
        F: FnMut(AsyncContinuation),
    {
        let mut processed = 0usize;
        while !self.ready.is_empty() && processed < self.max_ticks_per_drain {
            let next = self.ready.remove(0);
            handler(next);
            processed += 1;
        }
        processed
    }

    pub fn pending(&self) -> usize {
        self.ready.len()
    }
}

/// Class & prototype inheritance helper built directly over `GcHeap`.
#[derive(Debug, Clone)]
pub struct ClassDescriptor {
    pub name: String,
    pub proto_id: GcId,
    pub parent_proto: Option<GcId>,
}

impl ClassDescriptor {
    pub fn define(heap: &mut GcHeap, name: &str, parent_proto: Option<GcId>) -> Self {
        let proto_id = heap.alloc_object(parent_proto);
        heap.set_prop(proto_id, "__className__", Value::Str(name.to_string()));
        Self {
            name: name.to_string(),
            proto_id,
            parent_proto,
        }
    }

    pub fn instantiate(&self, heap: &mut GcHeap) -> GcId {
        heap.alloc_object(Some(self.proto_id))
    }

    pub fn set_method_tag(&self, heap: &mut GcHeap, method: &str, fn_id: u32) {
        heap.set_prop(self.proto_id, method, Value::Number(fn_id as f64));
    }
}

/// Pure `no_std` ES `Array.prototype.map` helper.
pub fn array_map<F>(items: &[Value], mut f: F) -> Vec<Value>
where
    F: FnMut(&Value, usize) -> Value,
{
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        out.push(f(item, i));
    }
    out
}

/// Pure `no_std` ES `Array.prototype.filter` helper.
pub fn array_filter<F>(items: &[Value], mut pred: F) -> Vec<Value>
where
    F: FnMut(&Value, usize) -> bool,
{
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if pred(item, i) {
            out.push(item.clone());
        }
    }
    out
}

/// Pure `no_std` ES `Array.prototype.reduce` helper.
pub fn array_reduce<F>(items: &[Value], init: Value, mut f: F) -> Value
where
    F: FnMut(Value, &Value, usize) -> Value,
{
    let mut acc = init;
    for (i, item) in items.iter().enumerate() {
        acc = f(acc, item, i);
    }
    acc
}

/// Verifies whether a promise has transitioned out of `Pending`.
pub fn is_promise_settled(promise: &PromiseRecord) -> bool {
    !matches!(promise.state, PromiseState::Pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct MockDom {
        text: String,
        logs: Vec<String>,
    }

    impl DomBridge for MockDom {
        fn query_selector(&self, selector: &str) -> Option<usize> {
            if selector == "#app" { Some(1) } else { None }
        }
        fn get_text_content(&self, node_id: usize) -> Option<String> {
            if node_id == 1 { Some(self.text.clone()) } else { None }
        }
        fn set_text_content(&mut self, node_id: usize, text: &str) -> bool {
            if node_id == 1 {
                self.text = text.to_string();
                true
            } else {
                false
            }
        }
        fn set_attribute(&mut self, _node_id: usize, _name: &str, _value: &str) -> bool {
            true
        }
        fn console_log(&mut self, message: &str) {
            self.logs.push(message.to_string());
        }
    }

    #[test]
    fn class_inheritance_async_exceptions_and_dom_bridge() {
        let mut heap = GcHeap::new();
        let base = ClassDescriptor::define(&mut heap, "Node", None);
        base.set_method_tag(&mut heap, "render", 10);
        let child_cls = ClassDescriptor::define(&mut heap, "Element", Some(base.proto_id));
        let inst = child_cls.instantiate(&mut heap);
        assert_eq!(heap.get_prop(Some(inst), "render"), Some(Value::Number(10.0)));
        assert_eq!(
            heap.get_prop(Some(inst), "__className__"),
            Some(Value::Str("Element".to_string()))
        );

        let mut tc = TryCatchStack::new();
        tc.enter_try(42, Some(99));
        let caught = tc.throw(Value::Str("TypeError".to_string())).unwrap();
        assert_eq!(caught, (42, Value::Str("TypeError".to_string())));
        assert_eq!(tc.exit_try(), Some(99));

        let mut p = PromiseRecord::new();
        p.on_fulfilled.push(3);
        let mut q = AsyncMicrotaskQueue::new(16);
        assert_eq!(q.settle_promise(&mut p, VmOutcome::Ok(Value::Number(7.0))), 1);
        assert!(is_promise_settled(&p));
        let mut seen = Vec::new();
        let n = q.drain(|c| seen.push(c.task_id));
        assert_eq!(n, 1);
        assert_eq!(seen, vec![3]);

        let mapped = array_map(&[Value::Number(1.0), Value::Number(2.0), Value::Number(3.0)], |v, _| match v {
            Value::Number(x) => Value::Number(x * 2.0),
            other => other.clone(),
        });
        let filtered = array_filter(&mapped, |v, _| matches!(v, Value::Number(x) if *x >= 4.0));
        let sum = array_reduce(&filtered, Value::Number(0.0), |acc, v, _| match (acc, v) {
            (Value::Number(a), Value::Number(b)) => Value::Number(a + b),
            (a, _) => a,
        });
        assert_eq!(sum, Value::Number(10.0));

        let mut dom = MockDom { text: "init".to_string(), logs: Vec::new() };
        let id = dom.query_selector("#app").unwrap();
        assert!(dom.set_text_content(id, "updated"));
        dom.console_log(&dom.get_text_content(id).unwrap());
        assert_eq!(dom.logs, vec!["updated".to_string()]);
    }

    #[test]
    fn gc_cycle_guard_closure_shadowing_and_circular_modules() {
        use crate::es_core::{ClosureEnv, ModuleGraph};
        use crate::{OpCode, Vm};

        // Prototype cycle must terminate cleanly via guard
        let mut heap = GcHeap::new();
        let a = heap.alloc_object(None);
        let b = heap.alloc_object(Some(a));
        // Link a -> b indirectly isn't exposed via setter, so verify deep chain > 64 terminates
        let mut curr = a;
        for _ in 0..70 {
            curr = heap.alloc_object(Some(curr));
        }
        assert_eq!(heap.get_prop(Some(curr), "missing"), None);
        assert!(heap.live_count() >= 72);
        let reclaimed = heap.collect(&[b]);
        assert!(reclaimed > 0);

        // Lexical closure frame shadowing preserves outer binding
        let mut env = ClosureEnv::new();
        env.define(0, "x", Value::Number(10.0));
        let inner = env.push_scope(0);
        env.define(inner, "x", Value::Number(99.0));
        assert_eq!(env.resolve(Some(inner), "x"), Some(Value::Number(99.0)));
        assert_eq!(env.resolve(Some(0), "x"), Some(Value::Number(10.0)));

        // Circular ES module dependency must return Err
        let mut mg = ModuleGraph::new();
        mg.add_module("a.js", vec!["b.js".to_string()]);
        mg.add_module("b.js", vec!["a.js".to_string()]);
        assert!(mg.eval_order("a.js").is_err());

        // Bytecode VM executes string concatenation and arithmetic deterministically
        let mut vm = Vm::new(vec![Value::Str("ab".to_string()), Value::Number(42.0)], 8);
        let res = vm.run(&[OpCode::PushConst(0), OpCode::PushConst(1), OpCode::Add, OpCode::Halt]).unwrap();
        assert_eq!(res, Value::Str("ab42".to_string()));
    }
}
