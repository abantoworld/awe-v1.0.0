//! Phase 3 ES Core Primitives (`#![no_std]` + `alloc`):
//! - Mark-and-sweep GC object arena (`GcHeap`)
//! - Lexical environment / closure frames (`EnvFrame`)
//! - Prototype chain property lookup
//! - Promise state machine (`Pending` / `Fulfilled` / `Rejected`)
//! - ES Module graph with cycle detection
//! - Structured exception outcome (`VmOutcome::Throw`)

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use crate::Value;

pub type GcId = usize;

pub const DEFAULT_MAX_GC_OBJECTS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcColor {
    White,
    Gray,
    Black,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcPhase {
    Idle,
    Marking,
    Sweeping,
}

#[derive(Debug, Clone)]
pub struct JsObject {
    pub prototype: Option<GcId>,
    pub props: BTreeMap<String, Value>,
    pub marked: bool,
    pub color: GcColor,
}

pub struct GcHeap {
    objects: Vec<Option<JsObject>>,
    free_list: Vec<GcId>,
    pub max_objects: usize,
    phase: GcPhase,
    gray_stack: Vec<GcId>,
    sweep_cursor: usize,
}

impl Default for GcHeap {
    fn default() -> Self {
        Self::new()
    }
}

impl GcHeap {
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_MAX_GC_OBJECTS)
    }

    pub fn with_capacity_limit(max_objects: usize) -> Self {
        Self {
            objects: Vec::new(),
            free_list: Vec::new(),
            max_objects: max_objects.max(1),
            phase: GcPhase::Idle,
            gray_stack: Vec::new(),
            sweep_cursor: 0,
        }
    }

    pub fn gc_phase(&self) -> GcPhase {
        self.phase
    }

    pub fn try_alloc_object(&mut self, prototype: Option<GcId>) -> Result<GcId, &'static str> {
        if self.live_count() >= self.max_objects {
            return Err("JS GC object quota exceeded");
        }
        let obj = JsObject {
            prototype,
            props: BTreeMap::new(),
            marked: false,
            color: GcColor::White,
        };
        if let Some(slot) = self.free_list.pop() {
            self.objects[slot] = Some(obj);
            Ok(slot)
        } else {
            let id = self.objects.len();
            self.objects.push(Some(obj));
            Ok(id)
        }
    }

    pub fn alloc_object(&mut self, prototype: Option<GcId>) -> GcId {
        self.try_alloc_object(prototype).unwrap_or(usize::MAX)
    }

    pub fn set_prop(&mut self, id: GcId, key: &str, val: Value) -> bool {
        if let Some(Some(obj)) = self.objects.get_mut(id) {
            obj.props.insert(key.to_string(), val);
            true
        } else {
            false
        }
    }

    /// Walks the ES prototype chain until property is found or root is reached.
    pub fn get_prop(&self, mut id: Option<GcId>, key: &str) -> Option<Value> {
        let mut guard = 0usize;
        while let Some(curr) = id {
            guard += 1;
            if guard > 64 {
                return None; // Prototype cycle guard
            }
            let obj = self.objects.get(curr)?.as_ref()?;
            if let Some(v) = obj.props.get(key) {
                return Some(v.clone());
            }
            id = obj.prototype;
        }
        None
    }

    /// Begins an incremental tricolor mark-and-sweep cycle from `roots`.
    pub fn start_incremental_gc(&mut self, roots: &[GcId]) {
        for slot in self.objects.iter_mut().flatten() {
            slot.marked = false;
            slot.color = GcColor::White;
        }
        self.gray_stack.clear();
        for &r in roots {
            if let Some(Some(obj)) = self.objects.get_mut(r) {
                if obj.color == GcColor::White {
                    obj.color = GcColor::Gray;
                    obj.marked = true;
                    self.gray_stack.push(r);
                }
            }
        }
        self.sweep_cursor = 0;
        self.phase = if self.gray_stack.is_empty() {
            GcPhase::Sweeping
        } else {
            GcPhase::Marking
        };
    }

    /// Executes up to `work_budget` tricolor mark or sweep steps without blocking for unbounded pauses.
    /// Returns `(cycle_completed, reclaimed_objects_in_step)`.
    pub fn step_incremental_gc(&mut self, work_budget: usize) -> (bool, usize) {
        if self.phase == GcPhase::Idle {
            return (true, 0);
        }
        let mut budget = work_budget.max(1);
        let mut reclaimed = 0usize;

        while budget > 0 && self.phase == GcPhase::Marking {
            if let Some(id) = self.gray_stack.pop() {
                let mut proto_child = None;
                if let Some(Some(obj)) = self.objects.get_mut(id) {
                    obj.color = GcColor::Black;
                    obj.marked = true;
                    proto_child = obj.prototype;
                }
                if let Some(proto) = proto_child {
                    if let Some(Some(pobj)) = self.objects.get_mut(proto) {
                        if pobj.color == GcColor::White {
                            pobj.color = GcColor::Gray;
                            pobj.marked = true;
                            self.gray_stack.push(proto);
                        }
                    }
                }
                budget -= 1;
            } else {
                self.phase = GcPhase::Sweeping;
                self.sweep_cursor = 0;
            }
        }

        if self.phase == GcPhase::Marking && self.gray_stack.is_empty() {
            self.phase = GcPhase::Sweeping;
            self.sweep_cursor = 0;
        }

        while budget > 0 && self.phase == GcPhase::Sweeping {
            if self.sweep_cursor >= self.objects.len() {
                self.phase = GcPhase::Idle;
                break;
            }
            let idx = self.sweep_cursor;
            self.sweep_cursor += 1;
            if let Some(obj) = &self.objects[idx] {
                if obj.color == GcColor::White {
                    self.objects[idx] = None;
                    self.free_list.push(idx);
                    reclaimed += 1;
                }
            }
            budget -= 1;
        }

        if self.phase == GcPhase::Sweeping && self.sweep_cursor >= self.objects.len() {
            self.phase = GcPhase::Idle;
        }

        (self.phase == GcPhase::Idle, reclaimed)
    }

    /// Full stop-the-world convenience wrapper over incremental tricolor collection.
    pub fn collect(&mut self, roots: &[GcId]) -> usize {
        self.start_incremental_gc(roots);
        let (_, reclaimed) = self.step_incremental_gc(usize::MAX);
        reclaimed
    }

    pub fn live_count(&self) -> usize {
        self.objects.iter().filter(|s| s.is_some()).count()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PromiseState {
    Pending,
    Fulfilled(Value),
    Rejected(Value),
}

pub struct PromiseRecord {
    pub state: PromiseState,
    pub on_fulfilled: Vec<usize>, // handler task IDs for EventLoop microtask queue
    pub on_rejected: Vec<usize>,
}

impl Default for PromiseRecord {
    fn default() -> Self {
        Self::new()
    }
}

impl PromiseRecord {
    pub fn new() -> Self {
        Self { state: PromiseState::Pending, on_fulfilled: Vec::new(), on_rejected: Vec::new() }
    }

    pub fn resolve(&mut self, val: Value) -> Vec<usize> {
        if !matches!(self.state, PromiseState::Pending) {
            return Vec::new();
        }
        self.state = PromiseState::Fulfilled(val);
        core::mem::take(&mut self.on_fulfilled)
    }

    pub fn reject(&mut self, err: Value) -> Vec<usize> {
        if !matches!(self.state, PromiseState::Pending) {
            return Vec::new();
        }
        self.state = PromiseState::Rejected(err);
        core::mem::take(&mut self.on_rejected)
    }
}

#[derive(Debug, Clone)]
pub struct EnvFrame {
    pub parent: Option<usize>,
    pub bindings: BTreeMap<String, Value>,
}

pub struct ClosureEnv {
    frames: Vec<EnvFrame>,
}

impl Default for ClosureEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl ClosureEnv {
    pub fn new() -> Self {
        Self { frames: vec![EnvFrame { parent: None, bindings: BTreeMap::new() }] }
    }

    pub fn try_push_scope(&mut self, parent: usize) -> Result<usize, &'static str> {
        if self.frames.len() >= 256 {
            return Err("JS closure scope depth limit exceeded");
        }
        let id = self.frames.len();
        self.frames.push(EnvFrame { parent: Some(parent), bindings: BTreeMap::new() });
        Ok(id)
    }

    pub fn push_scope(&mut self, parent: usize) -> usize {
        self.try_push_scope(parent).unwrap_or(parent)
    }

    pub fn define(&mut self, frame: usize, name: &str, val: Value) {
        if let Some(f) = self.frames.get_mut(frame) {
            f.bindings.insert(name.to_string(), val);
        }
    }

    pub fn resolve(&self, mut frame: Option<usize>, name: &str) -> Option<Value> {
        let mut hops = 0usize;
        while let Some(fid) = frame {
            hops += 1;
            if hops > 256 {
                return None;
            }
            let f = self.frames.get(fid)?;
            if let Some(v) = f.bindings.get(name) {
                return Some(v.clone());
            }
            frame = f.parent;
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum VmOutcome {
    Ok(Value),
    Throw(Value),
}

pub struct ModuleGraph {
    deps: BTreeMap<String, Vec<String>>,
}

impl Default for ModuleGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl ModuleGraph {
    pub fn new() -> Self {
        Self { deps: BTreeMap::new() }
    }

    pub fn add_module(&mut self, id: &str, imports: Vec<String>) {
        self.deps.insert(id.to_string(), imports);
    }

    /// Returns topological evaluation order or error if circular dependency detected.
    pub fn eval_order(&self, entry: &str) -> Result<Vec<String>, &'static str> {
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut order = Vec::new();
        self.dfs(entry, &mut visiting, &mut visited, &mut order)?;
        Ok(order)
    }

    fn dfs(
        &self,
        id: &str,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> Result<(), &'static str> {
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id.to_string()) {
            return Err("circular ES module import");
        }
        if let Some(children) = self.deps.get(id) {
            for c in children {
                self.dfs(c, visiting, visited, order)?;
            }
        }
        visiting.remove(id);
        visited.insert(id.to_string());
        order.push(id.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_prototype_promise_and_module_graph() {
        let mut heap = GcHeap::new();
        let proto = heap.alloc_object(None);
        heap.set_prop(proto, "greet", Value::Str("hello".to_string()));
        let child = heap.alloc_object(Some(proto));
        let _garbage = heap.alloc_object(None);
        assert_eq!(heap.get_prop(Some(child), "greet"), Some(Value::Str("hello".to_string())));
        assert_eq!(heap.collect(&[child]), 1);
        assert_eq!(heap.live_count(), 2);

        let mut p = PromiseRecord::new();
        p.on_fulfilled.push(7);
        assert_eq!(p.resolve(Value::Number(1.0)), vec![7]);

        let mut mg = ModuleGraph::new();
        mg.add_module("main.js", vec!["ui.js".to_string()]);
        mg.add_module("ui.js", vec![]);
        assert_eq!(mg.eval_order("main.js").unwrap(), vec!["ui.js".to_string(), "main.js".to_string()]);
    }
}
