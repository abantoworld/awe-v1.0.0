// ABANTO Event Loop & Task Scheduler Reference (Macrotask, Microtask, rAF, Timers)

export type TaskKind = 'macrotask' | 'microtask' | 'raf' | 'timer';

export interface QueuedTask {
  id: number;
  kind: TaskKind;
  label: string;
  dueTick: number;
  spawnsMicrotask?: string;
}

export interface LoopLogEntry {
  tick: number;
  phase: string;
  message: string;
}

export interface EventLoopState {
  tick: number;
  macrotasks: QueuedTask[];
  microtasks: QueuedTask[];
  rafQueue: QueuedTask[];
  timers: QueuedTask[];
  logs: LoopLogEntry[];
  nextId: number;
}

export function createInitialEventLoop(): EventLoopState {
  return {
    tick: 0,
    macrotasks: [
      { id: 1, kind: 'macrotask', label: 'DOMContentLoaded dispatch', dueTick: 0, spawnsMicrotask: 'Resolve ready() promise' },
      { id: 2, kind: 'macrotask', label: 'Fetch response body chunk', dueTick: 0 },
    ],
    microtasks: [
      { id: 3, kind: 'microtask', label: 'Promise.then(hydrateLayout)', dueTick: 0 },
    ],
    rafQueue: [
      { id: 4, kind: 'raf', label: 'requestAnimationFrame(compositeFrame)', dueTick: 0 },
    ],
    timers: [
      { id: 5, kind: 'timer', label: 'setTimeout(pollSocket, 2 ticks)', dueTick: 2 },
    ],
    logs: [
      { tick: 0, phase: 'init', message: 'Event loop initialized with 1 microtask, 2 macrotasks, 1 rAF, 1 timer.' },
    ],
    nextId: 6,
  };
}

export function enqueueTask(state: EventLoopState, kind: TaskKind, label: string, delayTicks = 0): EventLoopState {
  const task: QueuedTask = {
    id: state.nextId,
    kind,
    label,
    dueTick: state.tick + delayTicks,
  };
  return {
    ...state,
    nextId: state.nextId + 1,
    macrotasks: kind === 'macrotask' ? [...state.macrotasks, task] : state.macrotasks,
    microtasks: kind === 'microtask' ? [...state.microtasks, task] : state.microtasks,
    rafQueue: kind === 'raf' ? [...state.rafQueue, task] : state.rafQueue,
    timers: kind === 'timer' ? [...state.timers, task] : state.timers,
    logs: [
      ...state.logs,
      { tick: state.tick, phase: 'enqueue', message: `Queued ${kind}: ${label}${delayTicks > 0 ? ` (due tick ${task.dueTick})` : ''}` },
    ],
  };
}

// One deterministic turn following HTML Event Loop order:
// 1. Drain all due timers into macrotask queue
// 2. Run one macrotask (if any)
// 3. Drain ALL microtasks (high priority)
// 4. Flush rAF callbacks for paint/compositing
export function stepEventLoop(state: EventLoopState): EventLoopState {
  const nextTick = state.tick + 1;
  let macrotasks = [...state.macrotasks];
  let microtasks = [...state.microtasks];
  let rafQueue = [...state.rafQueue];
  let timers = [...state.timers];
  const logs = [...state.logs];
  let nextId = state.nextId;

  // Promote due timers
  const dueTimers = timers.filter((t) => t.dueTick <= nextTick);
  if (dueTimers.length > 0) {
    timers = timers.filter((t) => t.dueTick > nextTick);
    for (const dt of dueTimers) {
      macrotasks.push({ ...dt, kind: 'macrotask' });
      logs.push({ tick: nextTick, phase: 'timer', message: `Timer fired -> moved to macrotask queue: ${dt.label}` });
    }
  }

  // Run one macrotask
  if (macrotasks.length > 0) {
    const task = macrotasks.shift()!;
    logs.push({ tick: nextTick, phase: 'macrotask', message: `Executed macrotask #${task.id}: ${task.label}` });
    if (task.spawnsMicrotask) {
      microtasks.push({ id: nextId++, kind: 'microtask', label: task.spawnsMicrotask, dueTick: nextTick });
      logs.push({ tick: nextTick, phase: 'enqueue', message: `Macrotask enqueued microtask: ${task.spawnsMicrotask}` });
    }
  } else if (microtasks.length === 0 && rafQueue.length === 0) {
    logs.push({ tick: nextTick, phase: 'idle', message: 'All queues idle (sleeping on Kernel clock/IPC).' });
  }

  // Drain ALL microtasks
  while (microtasks.length > 0) {
    const mt = microtasks.shift()!;
    logs.push({ tick: nextTick, phase: 'microtask', message: `Drained microtask #${mt.id}: ${mt.label}` });
  }

  // Execute one rAF batch if macrotasks are drained or paint requested
  if (rafQueue.length > 0) {
    const currentRaf = rafQueue;
    rafQueue = [];
    for (const rf of currentRaf) {
      logs.push({ tick: nextTick, phase: 'render', message: `Composite rAF #${rf.id}: ${rf.label}` });
    }
  }

  return {
    tick: nextTick,
    macrotasks,
    microtasks,
    rafQueue,
    timers,
    logs: logs.slice(-40),
    nextId,
  };
}
