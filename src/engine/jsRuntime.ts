// ABANTO JavaScript Runtime Reference (Lexer + Parser + AST Evaluator, no host eval())

export type JsValue = number | string | boolean | null | JsValue[] | { [k: string]: JsValue } | JsFunction;

interface JsFunction {
  __fn: true;
  name: string;
  params: string[];
  body: Stmt[];
  env: Env;
}

function isJsFunction(v: JsValue): v is JsFunction {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && '__fn' in v && v.__fn === true;
}

type TokenKind =
  | 'number' | 'string' | 'ident' | 'punct' | 'op' | 'eof';

interface Token {
  kind: TokenKind;
  value: string;
  line: number;
}

type Expr =
  | { kind: 'num'; value: number }
  | { kind: 'str'; value: string }
  | { kind: 'bool'; value: boolean }
  | { kind: 'null' }
  | { kind: 'ident'; name: string }
  | { kind: 'array'; items: Expr[] }
  | { kind: 'object'; entries: Array<{ key: string; value: Expr }> }
  | { kind: 'unary'; op: string; arg: Expr }
  | { kind: 'binary'; op: string; left: Expr; right: Expr }
  | { kind: 'assign'; name: string; value: Expr }
  | { kind: 'member'; obj: Expr; prop: string }
  | { kind: 'index'; obj: Expr; key: Expr }
  | { kind: 'call'; callee: Expr; args: Expr[] };

type Stmt =
  | { kind: 'let'; name: string; init: Expr }
  | { kind: 'expr'; expr: Expr }
  | { kind: 'block'; body: Stmt[] }
  | { kind: 'if'; cond: Expr; cons: Stmt; alt: Stmt | null }
  | { kind: 'while'; cond: Expr; body: Stmt }
  | { kind: 'fn'; name: string; params: string[]; body: Stmt[] }
  | { kind: 'return'; expr: Expr | null };

interface Env {
  vars: Map<string, JsValue>;
  parent: Env | null;
}

class ReturnSignal {
  value: JsValue;
  constructor(value: JsValue) {
    this.value = value;
  }
}

export interface JsExecResult {
  logs: string[];
  result: string;
  tokensCount: number;
  astCount: number;
  error: string | null;
  stepsExecuted: number;
}

function lex(code: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 1;

  while (i < code.length) {
    const ch = code[i];
    if (ch === '\n') { line++; i++; continue; }
    if (ch === ' ' || ch === '\t' || ch === '\r') { i++; continue; }
    if (ch === '/' && code[i + 1] === '/') {
      while (i < code.length && code[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? code.length : end + 2;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < code.length && /[0-9.]/.test(code[i])) i++;
      tokens.push({ kind: 'number', value: code.slice(start, i), line });
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      i++;
      let out = '';
      while (i < code.length && code[i] !== q) {
        if (code[i] === '\\' && i + 1 < code.length) {
          i++;
          out += code[i] === 'n' ? '\n' : code[i];
        } else {
          out += code[i];
        }
        i++;
      }
      i++;
      tokens.push({ kind: 'string', value: out, line });
      continue;
    }
    if (/[a-zA-Z_$]/.test(ch)) {
      const start = i;
      while (i < code.length && /[a-zA-Z0-9_$]/.test(code[i])) i++;
      tokens.push({ kind: 'ident', value: code.slice(start, i), line });
      continue;
    }
    const three = code.slice(i, i + 3);
    if (three === '===' || three === '!==') {
      tokens.push({ kind: 'op', value: three, line });
      i += 3;
      continue;
    }
    const two = code.slice(i, i + 2);
    if (['==', '!=', '<=', '>=', '&&', '||', '+='].includes(two)) {
      tokens.push({ kind: 'op', value: two, line });
      i += 2;
      continue;
    }
    if ('+-*/%<>=!'.includes(ch)) {
      tokens.push({ kind: 'op', value: ch, line });
      i++;
      continue;
    }
    if ('(){}[];,.:\''.includes(ch)) {
      tokens.push({ kind: 'punct', value: ch, line });
      i++;
      continue;
    }
    throw new Error(`Unexpected character '${ch}' at line ${line}`);
  }
  tokens.push({ kind: 'eof', value: '', line });
  return tokens;
}

class Parser {
  private pos = 0;
  private tokens: Token[];
  constructor(tokens: Token[]) {
    this.tokens = tokens;
  }

  private peek(offset = 0): Token {
    return this.tokens[this.pos + offset] || this.tokens[this.tokens.length - 1];
  }
  private next(): Token {
    return this.tokens[this.pos++];
  }
  private expect(value: string) {
    const t = this.next();
    if (t.value !== value) throw new Error(`Expected '${value}', got '${t.value || 'EOF'}' (line ${t.line})`);
  }

  parseProgram(): Stmt[] {
    const body: Stmt[] = [];
    while (this.peek().kind !== 'eof') {
      if (this.peek().value === ';') { this.next(); continue; }
      body.push(this.parseStmt());
    }
    return body;
  }

  private parseStmt(): Stmt {
    const t = this.peek();
    if (t.kind === 'ident' && (t.value === 'let' || t.value === 'const' || t.value === 'var')) {
      this.next();
      const name = this.next().value;
      this.expect('=');
      const init = this.parseExpr();
      if (this.peek().value === ';') this.next();
      return { kind: 'let', name, init };
    }
    if (t.kind === 'ident' && t.value === 'function') {
      this.next();
      const name = this.next().value;
      this.expect('(');
      const params: string[] = [];
      while (this.peek().value !== ')') {
        params.push(this.next().value);
        if (this.peek().value === ',') this.next();
      }
      this.expect(')');
      const blk = this.parseBlock();
      return { kind: 'fn', name, params, body: blk.body };
    }
    if (t.kind === 'ident' && t.value === 'if') {
      this.next();
      this.expect('(');
      const cond = this.parseExpr();
      this.expect(')');
      const cons = this.parseStmt();
      let alt: Stmt | null = null;
      if (this.peek().kind === 'ident' && this.peek().value === 'else') {
        this.next();
        alt = this.parseStmt();
      }
      return { kind: 'if', cond, cons, alt };
    }
    if (t.kind === 'ident' && t.value === 'while') {
      this.next();
      this.expect('(');
      const cond = this.parseExpr();
      this.expect(')');
      const body = this.parseStmt();
      return { kind: 'while', cond, body };
    }
    if (t.kind === 'ident' && t.value === 'return') {
      this.next();
      if (this.peek().value === ';' || this.peek().value === '}') {
        if (this.peek().value === ';') this.next();
        return { kind: 'return', expr: null };
      }
      const expr = this.parseExpr();
      if (this.peek().value === ';') this.next();
      return { kind: 'return', expr };
    }
    if (t.value === '{') return this.parseBlock();

    const expr = this.parseExpr();
    if (this.peek().value === ';') this.next();
    return { kind: 'expr', expr };
  }

  private parseBlock(): { kind: 'block'; body: Stmt[] } {
    this.expect('{');
    const body: Stmt[] = [];
    while (this.peek().value !== '}' && this.peek().kind !== 'eof') {
      if (this.peek().value === ';') { this.next(); continue; }
      body.push(this.parseStmt());
    }
    this.expect('}');
    return { kind: 'block', body };
  }

  private parseExpr(): Expr {
    return this.parseAssign();
  }

  private parseAssign(): Expr {
    const left = this.parseLogicalOr();
    if (this.peek().value === '=' && left.kind === 'ident') {
      this.next();
      const value = this.parseAssign();
      return { kind: 'assign', name: left.name, value };
    }
    if (this.peek().value === '+=' && left.kind === 'ident') {
      this.next();
      const value = this.parseAssign();
      return { kind: 'assign', name: left.name, value: { kind: 'binary', op: '+', left, right: value } };
    }
    return left;
  }

  private parseLogicalOr(): Expr {
    let left = this.parseLogicalAnd();
    while (this.peek().value === '||') {
      const op = this.next().value;
      left = { kind: 'binary', op, left, right: this.parseLogicalAnd() };
    }
    return left;
  }

  private parseLogicalAnd(): Expr {
    let left = this.parseEquality();
    while (this.peek().value === '&&') {
      const op = this.next().value;
      left = { kind: 'binary', op, left, right: this.parseEquality() };
    }
    return left;
  }

  private parseEquality(): Expr {
    let left = this.parseComparison();
    while (['==', '!=', '===', '!=='].includes(this.peek().value)) {
      const op = this.next().value;
      left = { kind: 'binary', op, left, right: this.parseComparison() };
    }
    return left;
  }

  private parseComparison(): Expr {
    let left = this.parseAdditive();
    while (['<', '>', '<=', '>='].includes(this.peek().value)) {
      const op = this.next().value;
      left = { kind: 'binary', op, left, right: this.parseAdditive() };
    }
    return left;
  }

  private parseAdditive(): Expr {
    let left = this.parseMultiplicative();
    while (this.peek().value === '+' || this.peek().value === '-') {
      const op = this.next().value;
      left = { kind: 'binary', op, left, right: this.parseMultiplicative() };
    }
    return left;
  }

  private parseMultiplicative(): Expr {
    let left = this.parseUnary();
    while (['*', '/', '%'].includes(this.peek().value)) {
      const op = this.next().value;
      left = { kind: 'binary', op, left, right: this.parseUnary() };
    }
    return left;
  }

  private parseUnary(): Expr {
    if (this.peek().value === '-' || this.peek().value === '!') {
      const op = this.next().value;
      return { kind: 'unary', op, arg: this.parseUnary() };
    }
    return this.parsePostfix();
  }

  private parsePostfix(): Expr {
    let expr = this.parsePrimary();
    while (true) {
      if (this.peek().value === '.') {
        this.next();
        const prop = this.next().value;
        expr = { kind: 'member', obj: expr, prop };
      } else if (this.peek().value === '[') {
        this.next();
        const key = this.parseExpr();
        this.expect(']');
        expr = { kind: 'index', obj: expr, key };
      } else if (this.peek().value === '(') {
        this.next();
        const args: Expr[] = [];
        while (this.peek().value !== ')' && this.peek().kind !== 'eof') {
          args.push(this.parseExpr());
          if (this.peek().value === ',') this.next();
        }
        this.expect(')');
        expr = { kind: 'call', callee: expr, args };
      } else {
        break;
      }
    }
    return expr;
  }

  private parsePrimary(): Expr {
    const t = this.next();
    if (t.kind === 'number') return { kind: 'num', value: parseFloat(t.value) };
    if (t.kind === 'string') return { kind: 'str', value: t.value };
    if (t.kind === 'ident') {
      if (t.value === 'true') return { kind: 'bool', value: true };
      if (t.value === 'false') return { kind: 'bool', value: false };
      if (t.value === 'null') return { kind: 'null' };
      return { kind: 'ident', name: t.value };
    }
    if (t.value === '(') {
      const expr = this.parseExpr();
      this.expect(')');
      return expr;
    }
    if (t.value === '[') {
      const items: Expr[] = [];
      while (this.peek().value !== ']' && this.peek().kind !== 'eof') {
        items.push(this.parseExpr());
        if (this.peek().value === ',') this.next();
      }
      this.expect(']');
      return { kind: 'array', items };
    }
    if (t.value === '{') {
      const entries: Array<{ key: string; value: Expr }> = [];
      while (this.peek().value !== '}' && this.peek().kind !== 'eof') {
        const key = this.next().value;
        this.expect(':');
        const value = this.parseExpr();
        entries.push({ key, value });
        if (this.peek().value === ',') this.next();
      }
      this.expect('}');
      return { kind: 'object', entries };
    }
    throw new Error(`Unexpected token '${t.value}' at line ${t.line}`);
  }
}

export function formatJsValue(v: JsValue): string {
  if (v === null) return 'null';
  if (isJsFunction(v)) return `[Function: ${v.name}]`;
  if (Array.isArray(v)) return `[${v.map(formatJsValue).join(', ')}]`;
  if (typeof v === 'object') {
    return `{ ${Object.entries(v).map(([k, val]) => `${k}: ${formatJsValue(val)}`).join(', ')} }`;
  }
  return String(v);
}

export function executeJs(
  source: string,
  hostBindings?: { getElementText?: (id: string) => string; setElementText?: (id: string, text: string) => void }
): JsExecResult {
  const logs: string[] = [];
  let stepsExecuted = 0;
  const MAX_STEPS = 50000;

  try {
    const tokens = lex(source);
    const parser = new Parser(tokens);
    const ast = parser.parseProgram();

    const rootEnv: Env = { vars: new Map(), parent: null };

    const lookup = (env: Env, name: string): JsValue => {
      if (env.vars.has(name)) return env.vars.get(name)!;
      if (env.parent) return lookup(env.parent, name);
      throw new Error(`ReferenceError: ${name} is not defined`);
    };

    const assign = (env: Env, name: string, val: JsValue): JsValue => {
      if (env.vars.has(name)) {
        env.vars.set(name, val);
        return val;
      }
      if (env.parent) return assign(env.parent, name, val);
      env.vars.set(name, val);
      return val;
    };

    const tick = () => {
      stepsExecuted++;
      if (stepsExecuted > MAX_STEPS) throw new Error('Execution limit exceeded (possible infinite loop)');
    };

    const evalExpr = (expr: Expr, env: Env): JsValue => {
      tick();
      switch (expr.kind) {
        case 'num': return expr.value;
        case 'str': return expr.value;
        case 'bool': return expr.value;
        case 'null': return null;
        case 'ident': return lookup(env, expr.name);
        case 'array': return expr.items.map((item) => evalExpr(item, env));
        case 'object': {
          const obj: { [k: string]: JsValue } = {};
          for (const entry of expr.entries) obj[entry.key] = evalExpr(entry.value, env);
          return obj;
        }
        case 'unary': {
          const v = evalExpr(expr.arg, env);
          if (expr.op === '-') return -Number(v);
          return !v;
        }
        case 'assign':
          return assign(env, expr.name, evalExpr(expr.value, env));
        case 'member': {
          const obj = evalExpr(expr.obj, env);
          if (Array.isArray(obj) && expr.prop === 'length') return obj.length;
          if (typeof obj === 'string' && expr.prop === 'length') return obj.length;
          if (typeof obj === 'object' && obj !== null && !Array.isArray(obj) && !('__fn' in obj)) {
            return obj[expr.prop] ?? null;
          }
          return null;
        }
        case 'index': {
          const obj = evalExpr(expr.obj, env);
          const key = evalExpr(expr.key, env);
          if (Array.isArray(obj)) {
            const idx = Math.trunc(Number(key));
            return idx >= 0 && idx < obj.length ? obj[idx] : null;
          }
          if (typeof obj === 'string') {
            const idx = Math.trunc(Number(key));
            return idx >= 0 && idx < obj.length ? obj[idx] : null;
          }
          if (typeof obj === 'object' && obj !== null && !('__fn' in obj)) {
            return obj[String(key)] ?? null;
          }
          return null;
        }
        case 'binary': {
          const l = evalExpr(expr.left, env);
          const r = evalExpr(expr.right, env);
          switch (expr.op) {
            case '+': return (typeof l === 'string' || typeof r === 'string') ? `${l}${r}` : Number(l) + Number(r);
            case '-': return Number(l) - Number(r);
            case '*': return Number(l) * Number(r);
            case '/': return Number(l) / Number(r);
            case '%': return Number(l) % Number(r);
            case '<': return Number(l) < Number(r);
            case '>': return Number(l) > Number(r);
            case '<=': return Number(l) <= Number(r);
            case '>=': return Number(l) >= Number(r);
            case '==':
            case '===': return l === r;
            case '!=':
            case '!==': return l !== r;
            case '&&': return Boolean(l) ? r : l;
            case '||': return Boolean(l) ? l : r;
          }
          return null;
        }
        case 'call': {
          // Built-in console.log & document helpers
          if (expr.callee.kind === 'member' && expr.callee.obj.kind === 'ident') {
            const ns = expr.callee.obj.name;
            const fnName = expr.callee.prop;
            if (ns === 'console' && fnName === 'log') {
              const args = expr.args.map((a) => evalExpr(a, env));
              logs.push(args.map(formatJsValue).join(' '));
              return null;
            }
            if (ns === 'Math') {
              const args = expr.args.map((a) => Number(evalExpr(a, env)));
              if (fnName === 'sqrt') return Math.sqrt(args[0] ?? 0);
              if (fnName === 'abs') return Math.abs(args[0] ?? 0);
              if (fnName === 'floor') return Math.floor(args[0] ?? 0);
              if (fnName === 'max') return Math.max(...args);
              if (fnName === 'min') return Math.min(...args);
            }
            if (ns === 'document') {
              const args = expr.args.map((a) => String(evalExpr(a, env)));
              if (fnName === 'getElementText' && hostBindings?.getElementText) {
                return hostBindings.getElementText(args[0] || '');
              }
              if (fnName === 'setElementText' && hostBindings?.setElementText) {
                hostBindings.setElementText(args[0] || '', args[1] || '');
                logs.push(`[DOM] Updated #${args[0]} textContent`);
                return null;
              }
            }
          }
          const fn = evalExpr(expr.callee, env);
          if (isJsFunction(fn)) {
            const fnEnv: Env = { vars: new Map(), parent: fn.env };
            fn.params.forEach((p, idx) => {
              fnEnv.vars.set(p, expr.args[idx] ? evalExpr(expr.args[idx], env) : null);
            });
            try {
              for (const s of fn.body) execStmt(s, fnEnv);
            } catch (sig) {
              if (sig instanceof ReturnSignal) return sig.value;
              throw sig;
            }
            return null;
          }
          throw new Error('TypeError: Callee is not a function');
        }
      }
    };

    const execStmt = (stmt: Stmt, env: Env): JsValue => {
      tick();
      switch (stmt.kind) {
        case 'let': {
          const val = evalExpr(stmt.init, env);
          env.vars.set(stmt.name, val);
          return val;
        }
        case 'expr':
          return evalExpr(stmt.expr, env);
        case 'block': {
          const child: Env = { vars: new Map(), parent: env };
          let last: JsValue = null;
          for (const s of stmt.body) last = execStmt(s, child);
          return last;
        }
        case 'if':
          if (Boolean(evalExpr(stmt.cond, env))) return execStmt(stmt.cons, env);
          if (stmt.alt) return execStmt(stmt.alt, env);
          return null;
        case 'while': {
          let last: JsValue = null;
          while (Boolean(evalExpr(stmt.cond, env))) {
            tick();
            last = execStmt(stmt.body, env);
          }
          return last;
        }
        case 'fn': {
          const fn: JsFunction = { __fn: true, name: stmt.name, params: stmt.params, body: stmt.body, env };
          env.vars.set(stmt.name, fn);
          return fn;
        }
        case 'return':
          throw new ReturnSignal(stmt.expr ? evalExpr(stmt.expr, env) : null);
      }
    };

    let lastValue: JsValue = null;
    for (const stmt of ast) lastValue = execStmt(stmt, rootEnv);

    return {
      logs,
      result: formatJsValue(lastValue),
      tokensCount: tokens.length,
      astCount: ast.length,
      error: null,
      stepsExecuted,
    };
  } catch (err) {
    return {
      logs,
      result: '',
      tokensCount: 0,
      astCount: 0,
      error: err instanceof Error ? err.message : String(err),
      stepsExecuted,
    };
  }
}
