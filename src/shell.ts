/**
 * Just enough of a shell parser to know which programs a command line would run.
 *
 * Matching the text "pm2 kill" anywhere in a command would catch `pm2 kill`, and
 * would also refuse `git commit -m "never run pm2 kill"`, `grep -r "rm -rf" docs/` and a comment,
 * which is how a seatbelt gets unbuckled. So the guard reads the command the way a shell would: what
 * is quoted is an argument, what follows `#` is a comment, and what sits inside `$(...)`, backticks,
 * `bash -c '...'` or `ssh host '...'` is another command that will run, so it is read too.
 *
 * It is not a shell. It does not expand variables, resolve aliases or run anything, and it does not
 * need to be complete: where it meets something it cannot follow (an unterminated quote, nesting too
 * deep to be honest about) it says so in `uncertain`, and the classifier turns "could not read this,
 * and it mentions pm2" into a question for a person rather than a pass.
 *
 * No imports, on purpose. This runs on every shell command an agent proposes, as a hook the agent
 * waits for, so it must start in milliseconds — which rules out loading anything it does not need.
 */

export type Dialect = 'sh' | 'powershell';

export interface Word {
  /** The word with quoting removed. Expansions are kept as written: `$HOME` stays `$HOME`. */
  text: string;
  /** Some part of it was quoted, so it is one argument whatever it contains. */
  quoted: boolean;
  /**
   * Some part of it is only known when the shell runs: a variable, `$(...)`, a backtick. A pid list
   * from `$(lsof -t -i:3000)` is exactly the case that matters: it names processes nobody looked at.
   */
  dynamic: boolean;
  /** Commands substituted into this word — they run before the command the word belongs to. */
  subs: Script[];
}

export interface Redirect {
  op: string;
  target: Word | null;
}

export interface SimpleCommand {
  words: Word[];
  redirects: Redirect[];
  /** The body of a here-document fed to this command, when there was one. */
  heredoc: string | null;
}

/** Commands joined by `|`. Separate pipelines (`;`, `&&`, `||`, `&`, newlines) are separate entries. */
export interface Pipeline {
  stages: SimpleCommand[];
}

export interface Script {
  /** How it was read: a script from `pwsh -c` is PowerShell even inside a bash command. */
  dialect: Dialect;
  pipelines: Pipeline[];
  /** Why this could not be read completely. Empty when it could. */
  uncertain: string[];
}

/** Deeper than this and the honest answer is "I cannot tell", not a guess. */
export const MAX_DEPTH = 8;

const emptyWord = (): Word => ({ text: '', quoted: false, dynamic: false, subs: [] });

/**
 * Find the `)` that closes a `$(` or `(` opened just before `start`, honouring quotes and nesting.
 * Returns the index of that `)`, or -1 when there is none.
 */
function findClose(src: string, start: number, dialect: Dialect, open = '(', close = ')'): number {
  let depth = 1;
  let i = start;
  const escape = dialect === 'powershell' ? '`' : '\\';
  while (i < src.length) {
    const c = src[i]!;
    if (c === escape) { i += 2; continue; }
    if (c === "'") {
      const end = src.indexOf("'", i + 1);
      if (end < 0) return -1;
      i = end + 1;
      continue;
    }
    if (c === '"') {
      i += 1;
      while (i < src.length && src[i] !== '"') i += src[i] === escape ? 2 : 1;
      if (i >= src.length) return -1;
      i += 1;
      continue;
    }
    if (dialect === 'sh' && c === '`') {
      i += 1;
      while (i < src.length && src[i] !== '`') i += src[i] === '\\' ? 2 : 1;
      if (i >= src.length) return -1;
      i += 1;
      continue;
    }
    if (c === open) depth += 1;
    else if (c === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return -1;
}

const isBlank = (c: string): boolean => c === ' ' || c === '\t' || c === '\r';

class Parser {
  private i = 0;
  private readonly uncertain: string[] = [];
  private readonly pipelines: Pipeline[] = [];
  private stages: SimpleCommand[] = [];
  private cmd: SimpleCommand = { words: [], redirects: [], heredoc: null };
  /** Here-documents whose bodies start on the next line: the command each belongs to, and its end word. */
  private pendingHeredocs: Array<{ cmd: SimpleCommand; delimiter: string; strip: boolean }> = [];

  constructor(private readonly src: string, private readonly dialect: Dialect, private readonly depth: number) {}

  parse(): Script {
    if (this.depth > MAX_DEPTH) {
      return { dialect: this.dialect, pipelines: [], uncertain: ['nested too deeply to follow'] };
    }
    while (this.i < this.src.length) this.step();
    this.endPipeline();
    return { dialect: this.dialect, pipelines: this.pipelines, uncertain: this.uncertain };
  }

  private nested(text: string, dialect: Dialect = this.dialect): Script {
    const script = parse(text, dialect, this.depth + 1);
    for (const reason of script.uncertain) if (!this.uncertain.includes(reason)) this.uncertain.push(reason);
    return script;
  }

  private endCommand(): void {
    if (this.cmd.words.length > 0 || this.cmd.redirects.length > 0 || this.cmd.heredoc !== null) this.stages.push(this.cmd);
    this.cmd = { words: [], redirects: [], heredoc: null };
  }

  private endPipeline(): void {
    this.endCommand();
    if (this.stages.length > 0) this.pipelines.push({ stages: this.stages });
    this.stages = [];
  }

  private step(): void {
    const { src } = this;
    const c = src[this.i]!;
    const next = src[this.i + 1];

    if (isBlank(c)) { this.i += 1; return; }

    if (c === '\n') {
      this.i += 1;
      this.endPipeline();
      this.readHeredocBodies();
      return;
    }

    // A comment runs to the end of the line. Only where a word could start — `a#b` is one word.
    if (c === '#') {
      if (this.dialect === 'powershell' && next === '>') { this.i += 2; return; }
      const end = src.indexOf('\n', this.i);
      this.i = end < 0 ? src.length : end;
      return;
    }
    if (this.dialect === 'powershell' && c === '<' && next === '#') {
      const end = src.indexOf('#>', this.i + 2);
      if (end < 0) { this.uncertain.push('an unterminated block comment'); this.i = src.length; return; }
      this.i = end + 2;
      return;
    }

    // Control operators.
    if (c === ';') { this.i += next === ';' ? 2 : 1; this.endPipeline(); return; }
    if (c === '&' && next === '&') { this.i += 2; this.endPipeline(); return; }
    if (c === '|' && next === '|') { this.i += 2; this.endPipeline(); return; }
    if (c === '|') { this.i += next === '&' ? 2 : 1; this.endCommand(); return; }
    if (c === '&' && next !== '>') {
      // sh: run in the background. PowerShell: the call operator (`& pm2 kill`). Either way, what
      // follows is a command of its own.
      this.i += 1;
      this.endPipeline();
      return;
    }
    // Subshells and groups. Their insides are commands like any other; the brackets only change
    // which process runs them, which is no difference to what they do to a server.
    if (c === '(' || c === ')') { this.i += 1; this.endPipeline(); return; }
    if (this.dialect === 'powershell' && (c === '{' || c === '}')) { this.i += 1; this.endPipeline(); return; }

    // Redirections, and process substitution `<(...)` / `>(...)`.
    if (c === '<' || c === '>' || (c === '&' && next === '>')) {
      this.readRedirect();
      return;
    }

    const word = this.readWord();
    if (word) this.cmd.words.push(word);
  }

  private readRedirect(): void {
    const { src } = this;
    let op = '';
    if (src[this.i] === '&') { op = '&'; this.i += 1; }
    const c = src[this.i]!;
    if ((c === '<' || c === '>') && src[this.i + 1] === '(' && op === '') {
      // Process substitution: a command whose output (or input) stands in for a file. It runs.
      const close = findClose(src, this.i + 2, this.dialect);
      if (close < 0) { this.uncertain.push('an unterminated process substitution'); this.i = src.length; return; }
      const inner = this.nested(src.slice(this.i + 2, close));
      this.cmd.words.push({ text: '/dev/fd/63', quoted: false, dynamic: true, subs: [inner] });
      this.i = close + 1;
      return;
    }
    op += c;
    this.i += 1;
    while (this.i < src.length && /[<>&|-]/.test(src[this.i]!) && op.length < 3) {
      // `<<-` is a here-document that strips tabs; `>&`, `>>`, `>|`, `<<<`, `<>`.
      const ch = src[this.i]!;
      if (ch === '-' && op !== '<<') break;
      op += ch;
      this.i += 1;
    }
    while (this.i < src.length && isBlank(src[this.i]!)) this.i += 1;
    const target = this.i < src.length && src[this.i] !== '\n' ? this.readWord() : null;

    if ((op === '<<' || op === '<<-') && this.dialect === 'sh') {
      if (!target) { this.uncertain.push('a here-document with no delimiter'); return; }
      this.pendingHeredocs.push({ cmd: this.cmd, delimiter: target.text, strip: op === '<<-' });
      return;
    }
    this.cmd.redirects.push({ op, target });
  }

  /** After a newline: the bodies of the here-documents opened on the line that just ended. */
  private readHeredocBodies(): void {
    const pending = this.pendingHeredocs;
    this.pendingHeredocs = [];
    for (const doc of pending) {
      const lines: string[] = [];
      let found = false;
      while (this.i < this.src.length) {
        const end = this.src.indexOf('\n', this.i);
        const line = this.src.slice(this.i, end < 0 ? this.src.length : end).replace(/\r$/, '');
        this.i = end < 0 ? this.src.length : end + 1;
        const compare = doc.strip ? line.replace(/^\t+/, '') : line;
        if (compare === doc.delimiter) { found = true; break; }
        lines.push(doc.strip ? line.replace(/^\t+/, '') : line);
      }
      if (!found) this.uncertain.push('an unterminated here-document');
      doc.cmd.heredoc = lines.join('\n');
    }
  }

  /** Read one word, or null when the next thing is not a word (an operator, the end). */
  private readWord(): Word | null {
    return this.dialect === 'powershell' ? this.readPsWord() : this.readShWord();
  }

  private readShWord(): Word | null {
    const { src } = this;
    const word = emptyWord();
    let started = false;

    while (this.i < src.length) {
      const c = src[this.i]!;
      const next = src[this.i + 1];

      if (isBlank(c) || c === '\n' || c === ';' || c === '|' || c === '(' || c === ')') break;
      if (c === '&') break;
      if (c === '<' || c === '>') {
        // `2>`: the digits were a file descriptor, not a word.
        if (/^\d+$/.test(word.text) && !word.quoted && !word.dynamic) { word.text = ''; started = false; }
        break;
      }

      // A line continuation joins lines; it does not start a word of its own.
      if (c === '\\' && next === '\n') { this.i += 2; continue; }
      started = true;
      if (c === '\\') {
        if (next !== undefined) word.text += next;
        word.quoted = true;
        this.i += 2;
        continue;
      }
      if (c === "'") {
        const end = src.indexOf("'", this.i + 1);
        if (end < 0) {
          this.uncertain.push('an unterminated single quote');
          word.text += src.slice(this.i + 1);
          word.quoted = true;
          this.i = src.length;
          break;
        }
        word.text += src.slice(this.i + 1, end);
        word.quoted = true;
        this.i = end + 1;
        continue;
      }
      if (c === '"') {
        word.quoted = true;
        this.i += 1;
        let closed = false;
        while (this.i < src.length) {
          const d = src[this.i]!;
          if (d === '"') { closed = true; this.i += 1; break; }
          if (d === '\\') {
            const e = src[this.i + 1];
            if (e !== undefined && '$`"\\\n'.includes(e)) {
              if (e !== '\n') word.text += e;
              this.i += 2;
            } else {
              word.text += d;
              this.i += 1;
            }
            continue;
          }
          if (d === '$' || d === '`') { this.readExpansion(word); continue; }
          word.text += d;
          this.i += 1;
        }
        if (!closed) this.uncertain.push('an unterminated double quote');
        continue;
      }
      if (c === '$' || c === '`') { this.readExpansion(word); continue; }
      word.text += c;
      this.i += 1;
    }
    return started ? word : null;
  }

  /** `$(...)`, `$((...))`, `${...}`, `$NAME`, or a backtick substitution, appended to `word`. */
  private readExpansion(word: Word): void {
    const { src } = this;
    const c = src[this.i]!;
    const next = src[this.i + 1];

    if (c === '`') {
      let j = this.i + 1;
      let inner = '';
      while (j < src.length && src[j] !== '`') {
        if (src[j] === '\\' && src[j + 1] !== undefined && '`$\\'.includes(src[j + 1]!)) { inner += src[j + 1]; j += 2; continue; }
        inner += src[j];
        j += 1;
      }
      if (j >= src.length) {
        this.uncertain.push('an unterminated backtick');
        this.i = src.length;
      } else {
        this.i = j + 1;
      }
      word.subs.push(this.nested(inner));
      word.text += '$(…)';
      word.dynamic = true;
      return;
    }

    // c === '$'
    if (next === '(' && src[this.i + 2] === '(') {
      // Arithmetic. Not a command, but its value is not known until it runs.
      const close = findClose(src, this.i + 3, 'sh');
      const end = close >= 0 && src[close + 1] === ')' ? close + 2 : -1;
      if (end < 0) { this.uncertain.push('an unterminated arithmetic expansion'); this.i = src.length; return; }
      word.text += src.slice(this.i, end);
      word.dynamic = true;
      this.i = end;
      return;
    }
    if (next === '(') {
      const close = findClose(src, this.i + 2, 'sh');
      if (close < 0) {
        this.uncertain.push('an unterminated $(');
        word.subs.push(this.nested(src.slice(this.i + 2)));
        this.i = src.length;
      } else {
        word.subs.push(this.nested(src.slice(this.i + 2, close)));
        this.i = close + 1;
      }
      word.text += '$(…)';
      word.dynamic = true;
      return;
    }
    if (next === '{') {
      const close = findClose(src, this.i + 2, 'sh', '{', '}');
      if (close < 0) { this.uncertain.push('an unterminated ${'); this.i = src.length; return; }
      const inner = src.slice(this.i + 2, close);
      // `${HOME}` is `$HOME`. Anything fancier (`${X:-/}`) keeps its text, which is enough to see
      // that it is not a literal path.
      word.text += /^[A-Za-z_][A-Za-z0-9_]*$/.test(inner) ? `$${inner}` : src.slice(this.i, close + 1);
      word.dynamic = true;
      this.i = close + 1;
      return;
    }
    const name = /^[A-Za-z_][A-Za-z0-9_]*|^[0-9#?$!@*-]/.exec(src.slice(this.i + 1));
    if (name) {
      word.text += `$${name[0]}`;
      word.dynamic = true;
      this.i += 1 + name[0].length;
      return;
    }
    word.text += '$';
    this.i += 1;
  }

  private readPsWord(): Word | null {
    const { src } = this;
    const word = emptyWord();
    let started = false;

    while (this.i < src.length) {
      const c = src[this.i]!;
      const next = src[this.i + 1];
      if (isBlank(c) || c === '\n' || c === ';' || c === '|' || c === '(' || c === ')' || c === '{' || c === '}') break;
      if (c === '&') break;
      if (c === '<' || c === '>') {
        if (/^(\d+|\*)$/.test(word.text) && !word.quoted) { word.text = ''; started = false; }
        break;
      }
      if (c === '`' && next === '\n') { this.i += 2; continue; }
      started = true;
      if (c === '`') {
        if (next !== undefined) word.text += next;
        word.quoted = true;
        this.i += 2;
        continue;
      }
      if (c === "'") {
        word.quoted = true;
        this.i += 1;
        let closed = false;
        while (this.i < src.length) {
          if (src[this.i] === "'") {
            if (src[this.i + 1] === "'") { word.text += "'"; this.i += 2; continue; }
            closed = true;
            this.i += 1;
            break;
          }
          word.text += src[this.i];
          this.i += 1;
        }
        if (!closed) this.uncertain.push('an unterminated single quote');
        continue;
      }
      if (c === '"') {
        word.quoted = true;
        this.i += 1;
        let closed = false;
        while (this.i < src.length) {
          const d = src[this.i]!;
          if (d === '"') {
            if (src[this.i + 1] === '"') { word.text += '"'; this.i += 2; continue; }
            closed = true;
            this.i += 1;
            break;
          }
          if (d === '`') { word.text += src[this.i + 1] ?? ''; this.i += 2; continue; }
          if (d === '$') { this.readPsExpansion(word); continue; }
          word.text += d;
          this.i += 1;
        }
        if (!closed) this.uncertain.push('an unterminated double quote');
        continue;
      }
      if (c === '$' || (c === '@' && next === '(')) { this.readPsExpansion(word); continue; }
      word.text += c;
      this.i += 1;
    }
    return started ? word : null;
  }

  private readPsExpansion(word: Word): void {
    const { src } = this;
    const next = src[this.i + 1];
    if (next === '(') {
      const close = findClose(src, this.i + 2, 'powershell');
      if (close < 0) {
        this.uncertain.push('an unterminated $(');
        word.subs.push(this.nested(src.slice(this.i + 2)));
        this.i = src.length;
      } else {
        word.subs.push(this.nested(src.slice(this.i + 2, close)));
        this.i = close + 1;
      }
      word.text += '$(…)';
      word.dynamic = true;
      return;
    }
    if (next === '{') {
      const close = src.indexOf('}', this.i + 2);
      if (close < 0) { this.uncertain.push('an unterminated ${'); this.i = src.length; return; }
      word.text += `$${src.slice(this.i + 2, close)}`;
      word.dynamic = true;
      this.i = close + 1;
      return;
    }
    // `$env:HOME`, `$HOME`, `$_`.
    const name = /^(?:[A-Za-z_][A-Za-z0-9_]*:)?[A-Za-z_?][A-Za-z0-9_]*/.exec(src.slice(this.i + 1));
    if (name) {
      word.text += `$${name[0]}`;
      word.dynamic = true;
      this.i += 1 + name[0].length;
      return;
    }
    word.text += '$';
    this.i += 1;
  }
}

/** Parse a command line into the pipelines and simple commands it would run. */
export function parse(src: string, dialect: Dialect = 'sh', depth = 0): Script {
  return new Parser(src, dialect, depth).parse();
}

/** Every simple command in a script, including those substituted into words, in source order. */
export function* walkCommands(script: Script): Generator<SimpleCommand> {
  for (const pipeline of script.pipelines) {
    for (const stage of pipeline.stages) {
      yield stage;
      for (const word of stage.words) for (const sub of word.subs) yield* walkCommands(sub);
      for (const redirect of stage.redirects) for (const sub of redirect.target?.subs ?? []) yield* walkCommands(sub);
    }
  }
}
