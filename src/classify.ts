/**
 * Is this shell command safe to let an AI agent run on a server? `allow`, `ask` or `deny`.
 *
 * Why this exists: on a server shared by many apps, a command that is harmless on a laptop
 * (`pm2 kill`, `pm2 save`, `docker system prune`) acts on every app at once.
 *
 * So the line drawn here is about blast radius, not about whether a command is "dangerous":
 *
 *   deny   acts on everything on the machine, or cannot be undone — `pm2 kill`, `pm2 restart all`,
 *          `rm -rf /`, `docker system prune`, killing whatever happens to hold a port.
 *   ask    acts on one named thing and loses something — `pm2 delete api`, `git reset --hard`,
 *          `rm -rf ./dist`. A person should see it first; it is often exactly right.
 *   allow  nothing here recognised it. That is all `allow` means.
 *
 * Where there is a narrower command that does what was probably wanted, it is offered as
 * `saferAlternative` — the deny message is only useful if it says what to do instead.
 *
 * THIS IS A SEATBELT, NOT A SANDBOX. It reads command text. A command assembled at run time
 * (`$(echo cG0yIGtpbGw= | base64 -d)`), a script file whose contents it never sees, or an alias it
 * cannot resolve will get past it. It is built to stop the ordinary, well-meant command that would
 * take a server down — not an adversary.
 */

import { parse, walkCommands, type Dialect, type Script, type SimpleCommand, type Word } from './shell';

export type GuardVerdict = 'allow' | 'ask' | 'deny';

export interface Classification {
  verdict: GuardVerdict;
  /** A stable id for the rule that decided, e.g. `pm2-kill`. `none` when nothing matched. */
  rule: string;
  /** Why, in a sentence a person can act on. */
  reason: string;
  /** A narrower command that probably does what was wanted. */
  saferAlternative?: string;
}

export const SEATBELT_NOTE = 'blast-guard reads command text; it is a seatbelt, not a sandbox. A command built at run time or hidden in a script file can get past it.';

/** Longer than this is not a command an agent typed; it is read as far as this and marked uncertain. */
const MAX_LENGTH = 100_000;

const UPSTREAM_MAX = 16;

const RANK: Record<GuardVerdict, number> = { allow: 0, ask: 1, deny: 2 };

type Finding = Classification;

const deny = (rule: string, reason: string, saferAlternative?: string): Finding =>
  ({ verdict: 'deny', rule, reason, ...(saferAlternative ? { saferAlternative } : {}) });
const ask = (rule: string, reason: string, saferAlternative?: string): Finding =>
  ({ verdict: 'ask', rule, reason, ...(saferAlternative ? { saferAlternative } : {}) });

// ── Words that mean a person should look when the parser could not read the command ──────────────
//
// Matched against the raw text, only when parsing was incomplete. A clean parse never consults it,
// which is what keeps `echo "pm2 kill"` allowed.
/** Programs that turn encoded text back into a script: `echo … | base64 -d | sh`. */
const DECODERS = new Set(['base64', 'base32', 'basenc', 'xxd', 'openssl', 'gunzip', 'zcat', 'gzip', 'bzcat', 'xzcat', 'unxz', 'uudecode', 'rev']);

/** Tools whose blast radius is decided by their subcommand: `pm2 $ACTION all` cannot be judged. */
const SUBCOMMAND_TOOLS = new Set(['pm2', 'docker', 'podman', 'systemctl', 'service', 'kubectl', 'helm', 'terraform', 'tofu', 'pulumi']);

const DANGER_WORDS = /\b(pm2|rm|rmdir|remove-item|del|mkfs[\w.]*|dd|wipefs|shred|kill|killall|pkill|taskkill|stop-process|fuser|systemctl|service|iptables|ip6tables|nft|ufw|chmod|chown|drop|truncate|terraform|tofu|pulumi|kubectl|helm|docker|podman|reboot|shutdown|poweroff|halt|git|aws|gcloud|npm|crontab|prisma|redis-cli|dropdb|format-volume|restart-computer|stop-computer|eval|iex|invoke-expression)\b/i;

// ── Paths ────────────────────────────────────────────────────────────────────────────────────────

/** Directories whose recursive removal, chmod or chown takes the machine (or everyone's data) with it. */
const SYSTEM_DIRS = new Set([
  '/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib32', '/lib64', '/media', '/mnt', '/opt',
  '/proc', '/root', '/run', '/sbin', '/snap', '/srv', '/sys', '/usr', '/usr/bin', '/usr/lib',
  '/usr/local', '/usr/sbin', '/usr/share', '/var', '/var/lib', '/var/log', '/var/www', '/var/lib/docker',
  '/var/lib/postgresql', '/var/lib/mysql',
  '~', '$home', '$env:userprofile', '$env:homepath', '$env:systemroot', '$env:windir', '$env:systemdrive',
  'c:', 'c:/windows', 'c:/users', 'c:/program files', 'c:/program files (x86)', 'c:/programdata',
]);

function posixNormalize(path: string): string {
  const absolute = path.startsWith('/');
  const parts: string[] = [];
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') { parts.pop(); continue; }
    parts.push(part);
  }
  return (absolute ? '/' : '') + parts.join('/');
}

/**
 * Whether a path, as written, is a whole system directory, a home directory, or the root — including
 * through `..`, trailing slashes and a trailing `*` (`/var/*` empties /var as surely as `/var`).
 */
export function isSystemPath(raw: string): boolean {
  let path = raw.trim().replace(/\\/g, '/').toLowerCase();
  if (path === '') return false;
  path = path.replace(/^\$\{home\}/, '$home').replace(/^\$env:home\b/, '$home');
  // Strip trailing globs and slashes: `/var/*`, `/var/`, `~/*`, `c:/*`.
  for (;;) {
    const before = path;
    path = path.replace(/\/\*$/, '/').replace(/\/\.$/, '/');
    if (path.length > 1) path = path.replace(/\/+$/, '');
    if (path === before) break;
  }
  // `//` and `///` stripped down to nothing were the root.
  if (path === '') return true;
  if (path.startsWith('/')) path = posixNormalize(path) || '/';
  if (/^[a-z]:$/.test(path)) return true;
  if (/^[a-z]:\//.test(path)) path = `c:${path.slice(2)}`;
  return SYSTEM_DIRS.has(path);
}

// ── Command words ────────────────────────────────────────────────────────────────────────────────

/** `/usr/bin/pm2`, `pm2.cmd`, `PM2` and `\pm2` all run pm2. */
export function commandName(text: string): string {
  const base = text.replace(/\\/g, '/').split('/').pop() ?? text;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, '');
}

const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'busybox']);
const POWERSHELLS = new Set(['powershell', 'pwsh']);

/** Services that every app on a box depends on. Stopping one is an outage for all of them. */
const SHARED_SERVICES = new Set([
  'nginx', 'caddy', 'apache2', 'httpd', 'haproxy', 'traefik', 'docker', 'docker.socket', 'containerd',
  'postgresql', 'postgres', 'mysql', 'mysqld', 'mariadb', 'redis', 'redis-server', 'mongod', 'mongodb',
  'memcached', 'rabbitmq-server', 'ssh', 'sshd', 'networking', 'networkmanager', 'systemd-networkd',
  'systemd-resolved', 'firewalld', 'php-fpm', 'w3svc', 'com.docker.service', 'pm2',
]);

/** Normalise a unit name: `postgresql@14-main.service` is postgresql; `pm2-ubuntu` is the PM2 daemon. */
function unitBase(unit: string): string {
  const name = unit.toLowerCase().replace(/\.service$/, '').replace(/@.*$/, '');
  if (/^pm2(-[\w.-]+)?$/.test(name)) return 'pm2';
  if (/^php[\d.]*-fpm$/.test(name)) return 'php-fpm';
  if (/^postgresql[\d.-]*$/.test(name)) return 'postgresql';
  return name;
}

const PROCESS_NAMES_EVERYONE_RUNS = new Set([
  'node', 'nodejs', 'npm', 'npx', 'pm2', 'pm2 v', 'god daemon', 'bun', 'deno', 'python', 'python3',
  'java', 'ruby', 'php', 'php-fpm', 'nginx', 'caddy', 'docker', 'dockerd', 'containerd', 'postgres',
  'mysqld', 'redis-server', 'gunicorn', 'uwsgi', 'next-server', 'node.exe',
]);

interface Ctx {
  dialect: Dialect;
  depth: number;
  /**
   * The stages before this one in its pipeline, for `ps … | grep node | xargs kill` — at most the
   * last UPSTREAM_MAX of them. Copying every earlier stage for every stage made a 25,000-stage pipe
   * take 1.3 s to classify (measured); a real one is a handful of stages, and a pid list is made by
   * the few right before the kill.
   */
  upstream: SimpleCommand[];
  /** Arguments arrive from stdin through xargs, so the real target list is unknown. */
  viaXargs: boolean;
}

const texts = (words: Word[]): string[] => words.map((w) => w.text);

/** Split short flags (`-rf` → r, f), long flags and positional arguments. Stops at `--`. */
function flagsOf(args: Word[], withValue: Set<string> = new Set()): { short: Set<string>; long: Set<string>; values: Map<string, string>; positional: Word[] } {
  const short = new Set<string>();
  const long = new Set<string>();
  const values = new Map<string, string>();
  const positional: Word[] = [];
  let ended = false;
  for (let i = 0; i < args.length; i += 1) {
    const word = args[i]!;
    const t = word.text;
    if (ended || t === '-' || !t.startsWith('-')) { positional.push(word); continue; }
    if (t === '--') { ended = true; continue; }
    if (t.startsWith('--')) {
      const [name, inline] = t.slice(2).split(/=(.*)/s, 2) as [string, string | undefined];
      long.add(name.toLowerCase());
      if (inline !== undefined) values.set(name.toLowerCase(), inline);
      else if (withValue.has(`--${name.toLowerCase()}`) && args[i + 1]) { values.set(name.toLowerCase(), args[i + 1]!.text); i += 1; }
      continue;
    }
    const letters = t.slice(1);
    for (let j = 0; j < letters.length; j += 1) {
      const ch = letters[j]!;
      short.add(ch);
      if (withValue.has(`-${ch}`)) {
        const rest = letters.slice(j + 1);
        if (rest) values.set(ch, rest);
        else if (args[i + 1]) { values.set(ch, args[i + 1]!.text); i += 1; }
        break;
      }
    }
  }
  return { short, long, values, positional };
}

/** Positional arguments, skipping options and the values of options known to take one. */
function positionals(args: Word[], withValue: Set<string> = new Set()): Word[] {
  return flagsOf(args, withValue).positional;
}

// ── Unwrapping: the command that actually runs ───────────────────────────────────────────────────

const SUDO_VALUE = new Set(['-u', '-g', '-h', '-p', '-C', '-D', '-r', '-t', '-U', '-T', '-R']);
const SSH_VALUE = 'BbcDEeFIiJLlmOoPpQRSWw';

/**
 * Skip leading options of a wrapper command and return the index of the wrapped command.
 * `valueShort` lists the short options that take a value; `stopAtFirst` says the wrapped command
 * starts at the first word that is not an option.
 */
function skipOptions(words: Word[], start: number, valueShort: Set<string>, valueLong: Set<string> = new Set()): number {
  let i = start;
  while (i < words.length) {
    const t = words[i]!.text;
    if (t === '--') return i + 1;
    if (!t.startsWith('-') || t === '-') return i;
    if (t.startsWith('--')) {
      if (!t.includes('=') && valueLong.has(t)) i += 1;
      i += 1;
      continue;
    }
    // `-u root`: the value is the next word. `-uroot`: it is attached.
    if (valueShort.has(t.slice(0, 2)) && t.length === 2) i += 1;
    i += 1;
  }
  return i;
}

interface Unwrapped {
  /** The words of the command that will actually run, wrappers removed. */
  words: Word[];
  /** Scripts handed to an interpreter (`bash -c`, `ssh host '…'`, `eval`), already parsed. */
  scripts: Script[];
  viaXargs: boolean;
  /** Something wrapped a command in a way that cannot be read (`powershell -EncodedCommand`). */
  opaque: string | null;
}

function joinWords(words: Word[]): string {
  return words.map((w) => w.text).join(' ');
}

/** Shell words that introduce a command rather than being one: `if pm2 kill; then …`. */
const KEYWORDS = new Set(['{', '}', '!', 'if', 'then', 'elif', 'else', 'do', 'while', 'until', 'fi', 'done']);

function unwrap(cmd: SimpleCommand, ctx: Ctx): Unwrapped {
  let words = cmd.words.slice();
  const scripts: Script[] = [];
  let viaXargs = ctx.viaXargs;
  let opaque: string | null = null;
  const nest = (text: string, dialect: Dialect = 'sh'): void => { scripts.push(parse(text, dialect, ctx.depth + 1)); };
  /** A script arriving on stdin: `echo 'pm2 kill' | bash`, `bash <<EOF`, `ssh host <<< '…'`. */
  const nestStdin = (dialect: Dialect = 'sh'): void => { for (const text of stdinScriptFor(ctx.upstream, cmd)) nest(text, dialect); };

  for (let guard = 0; guard < 16 && words.length > 0; guard += 1) {
    const first = words[0]!;
    // Assignments before a command (`NODE_ENV=production pm2 …`), group braces and `!`.
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(first.text) || KEYWORDS.has(first.text)) {
      words = words.slice(1);
      continue;
    }
    const name = commandName(first.text);

    if (name === 'sudo' || name === 'doas' || name === 'run0') {
      words = words.slice(skipOptions(words, 1, name === 'doas' ? new Set(['-u', '-C']) : SUDO_VALUE));
      continue;
    }
    if (name === 'env') {
      let i = 1;
      while (i < words.length) {
        const t = words[i]!.text;
        if (t === '-S' || t === '--split-string') { nest(joinWords(words.slice(i + 1))); words = []; break; }
        if (t.startsWith('--split-string=')) { nest([t.slice(15), ...words.slice(i + 1).map((w) => w.text)].join(' ')); words = []; break; }
        if (t === '-u' || t === '-C' || t === '--unset' || t === '--chdir') { i += 2; continue; }
        if (t.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { i += 1; continue; }
        break;
      }
      words = words.slice(i);
      continue;
    }
    if (['nohup', 'exec', 'builtin', 'setsid', 'chronic', 'unbuffer', 'caffeinate', 'stdbuf', 'nice', 'ionice', 'time', 'command', 'chrt', 'taskset'].includes(name)) {
      // `command -v pm2` looks pm2 up; it does not run it.
      if (name === 'command' && words.slice(1).some((w) => w.text === '-v' || w.text === '-V')) return { words: [], scripts, viaXargs, opaque };
      const values = new Set(['-n', '-c', '-p', '-i', '-o', '-e', '-a']);
      words = words.slice(skipOptions(words, 1, name === 'time' ? new Set(['-o', '-f']) : values));
      // `chrt 10 cmd`, `taskset 0x1 cmd`: a positional before the command.
      if ((name === 'chrt' || name === 'taskset') && words.length > 1) words = words.slice(1);
      continue;
    }
    if (name === 'timeout') {
      const i = skipOptions(words, 1, new Set(['-s', '-k']), new Set(['--signal', '--kill-after']));
      words = words.slice(i + 1); // the duration
      continue;
    }
    if (name === 'watch') {
      words = words.slice(skipOptions(words, 1, new Set(['-n', '-q']), new Set(['--interval'])));
      if (words.length === 1 && words[0]!.quoted) { nest(words[0]!.text); words = []; }
      continue;
    }
    if (name === 'xargs') {
      words = words.slice(skipOptions(words, 1, new Set(['-I', '-n', '-P', '-L', '-s', '-d', '-E', '-a']), new Set(['--max-args', '--max-procs', '--delimiter', '--arg-file', '--replace'])));
      viaXargs = true;
      continue;
    }
    if (name === 'npx' || name === 'bunx' || name === 'pnpx') {
      const rest = words.slice(1);
      const c = rest.findIndex((w) => w.text === '-c' || w.text === '--call');
      if (c >= 0 && rest[c + 1]) { nest(rest[c + 1]!.text); words = []; break; }
      words = words.slice(skipOptions(words, 1, new Set(['-p']), new Set(['--package'])));
      continue;
    }
    if ((name === 'pnpm' || name === 'yarn' || name === 'npm' || name === 'bun') && words[1] && ['dlx', 'exec', 'x'].includes(words[1].text)) {
      words = words.slice(skipOptions(words, 2, new Set(['-c', '-p']), new Set(['--package'])));
      continue;
    }
    if (name === 'runuser' || name === 'su') {
      const rest = words.slice(1);
      const c = rest.findIndex((w) => w.text === '-c' || w.text === '--command');
      if (c >= 0 && rest[c + 1]) { nest(rest[c + 1]!.text); words = []; break; }
      const inline = rest.find((w) => w.text.startsWith('--command='));
      if (inline) { nest(inline.text.slice(10)); words = []; break; }
      if (name === 'runuser') { words = words.slice(skipOptions(words, 1, new Set(['-u', '-g', '-G', '-l']))); continue; }
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'wsl') {
      words = words.slice(skipOptions(words, 1, new Set(['-d', '-u']), new Set(['--distribution', '--user', '--cd'])));
      if (words[0] && (words[0].text === '-e' || words[0].text === '--exec')) words = words.slice(1);
      continue;
    }
    if (SHELLS.has(name)) {
      // `bash -c 'script'`, `bash -lc 'script'`, `sh -ec 'script'`. Anything else runs a file or
      // reads stdin, which the pipeline rule below handles.
      const rest = words.slice(1);
      const c = rest.findIndex((w) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(w.text) && !w.text.startsWith('--'));
      if (c >= 0) {
        const script = rest[c + 1];
        if (script) {
          // `sh -c "$(echo … | base64 -d)"` or `sh -c "$CMD"`: the script only exists when it runs.
          // A script that merely mentions a variable (`cd $DIR && npm test`) is still read normally.
          if (script.subs.length > 0 || /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(script.text)) {
            opaque = 'a shell script assembled when it runs ($(...) or a variable)';
          }
          nest(script.text);
        }
      } else if (!rest.some((w) => !w.text.startsWith('-'))) {
        // No -c and no script file: the shell reads its script from stdin.
        const prev = ctx.upstream[ctx.upstream.length - 1];
        const decoder = prev ? commandName(upstreamWords(prev)[0]?.text ?? '') : '';
        if (DECODERS.has(decoder)) opaque = `a script decoded by ${decoder} and piped into a shell`;
        nestStdin();
      }
      return { words: [], scripts, viaXargs, opaque };
    }
    if (POWERSHELLS.has(name)) {
      const rest = words.slice(1);
      const enc = rest.findIndex((w) => /^-e(c|nc|ncodedcommand)?$/i.test(w.text) || /^-encodedcommand$/i.test(w.text));
      if (enc >= 0) opaque = 'a PowerShell -EncodedCommand, which cannot be read without running it';
      const c = rest.findIndex((w) => /^-(c|command)$/i.test(w.text));
      if (c >= 0) nest(joinWords(rest.slice(c + 1)), 'powershell');
      else {
        // `pwsh -NoProfile "pm2 kill"`: the first positional is the command.
        const firstPositional = rest.findIndex((w, i) => !w.text.startsWith('-') && !(i > 0 && /^-(executionpolicy|ep|file|f|workingdirectory|wd|configurationname|outputformat|of|inputformat|if|windowstyle|w)$/i.test(rest[i - 1]!.text)));
        const prev = firstPositional > 0 ? rest[firstPositional - 1]!.text : '';
        if (firstPositional >= 0 && !/^-(file|f)$/i.test(prev)) nest(joinWords(rest.slice(firstPositional)), 'powershell');
        else if (firstPositional < 0) nestStdin('powershell');
      }
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'cmd') {
      const c = words.findIndex((w) => /^\/[ck]$/i.test(w.text));
      if (c >= 0) nest(joinWords(words.slice(c + 1)));
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'eval') { nest(joinWords(words.slice(1))); return { words: [], scripts, viaXargs, opaque }; }
    if (name === 'iex' || name === 'invoke-expression') {
      const rest = words.slice(1).filter((w) => !/^-command$/i.test(w.text));
      nest(joinWords(rest), 'powershell');
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'invoke-command' || name === 'icm') {
      // The script block's contents were already split into commands of their own by the parser.
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'alias') {
      // `alias x='pm2 kill'` defines nothing dangerous by itself — but `x` will run it, and an
      // alias is a name this parser cannot resolve later. Read the definition now.
      for (const word of words.slice(1)) {
        const eq = word.text.indexOf('=');
        if (eq > 0) nest(word.text.slice(eq + 1));
      }
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'ssh' || name === 'autossh' || name === 'mosh') {
      // ssh [options] host [command…]. The remote command is a shell script for the far side, and
      // it is how a command reaches a server — so it is read like one.
      let i = 1;
      while (i < words.length) {
        const t = words[i]!.text;
        if (t === '--') { i += 1; break; }
        if (!t.startsWith('-')) break;
        const letter = t[1] ?? '';
        if (t.length === 2 && SSH_VALUE.includes(letter)) i += 2;
        else i += 1;
      }
      const remote = words.slice(i + 1);
      if (remote.length > 0) nest(joinWords(remote));
      nestStdin();
      return { words: [], scripts, viaXargs, opaque };
    }
    if (name === 'gcloud' && words.some((w) => w.text === 'ssh')) {
      const k = words.findIndex((w) => w.text === '--command');
      if (k >= 0 && words[k + 1]) nest(words[k + 1]!.text);
      const inline = words.find((w) => w.text.startsWith('--command='));
      if (inline) nest(inline.text.slice(10));
      return { words: [], scripts, viaXargs, opaque };
    }
    if ((name === 'docker' || name === 'podman') && words[1]?.text === 'exec') {
      const i = skipOptions(words, 2, new Set(['-e', '-u', '-w']), new Set(['--env', '--user', '--workdir', '--env-file', '--detach-keys']));
      words = words.slice(i + 1); // the container
      continue;
    }
    if (name === 'kubectl' && words[1]?.text === 'exec') {
      const dash = words.findIndex((w) => w.text === '--');
      if (dash < 0) return { words: [], scripts, viaXargs, opaque };
      words = words.slice(dash + 1);
      continue;
    }
    break;
  }
  return { words, scripts, viaXargs, opaque };
}

// ── The rules ────────────────────────────────────────────────────────────────────────────────────

const RESTART_ONE = 'Restart only your app: pm2 restart <name>. Check first with pm2 describe <name>.';

function pm2Rule(args: Word[]): Finding | null {
  const { long, positional } = flagsOf(args, new Set(['--name', '--namespace', '-n']));
  const [sub, ...targets] = texts(positional);
  if (!sub) return null;
  const verb = sub.toLowerCase();
  const all = targets.some((t) => t.toLowerCase() === 'all');
  const regex = targets.some((t) => /^\/.+\/$/.test(t));

  switch (verb) {
    case 'kill':
      return deny('pm2-kill',
        'pm2 kill stops the PM2 daemon and every app it runs; on a shared server, every other app too.',
        RESTART_ONE);
    case 'resurrect':
      return deny('pm2-resurrect',
        'pm2 resurrect replaces what is running with whatever list was last saved, which may be stale or empty.',
        'Start your app by name: pm2 start <ecosystem file> --only <name>. Check pm2 ls first.');
    case 'save':
      if (long.has('force')) {
        return deny('pm2-save-force',
          'pm2 save --force writes the current process list over the saved one even when it is empty; that is how a list of every app on a server gets replaced with nothing.',
          'Run pm2 ls, confirm every app that should be running is online, then pm2 save without --force.');
      }
      return ask('pm2-save',
        'pm2 save makes the current process list the one PM2 restores after a reboot. Any app that is stopped, errored or deleted right now stays that way after the next reboot.',
        'Run pm2 ls first and check every app that should survive a reboot shows online.');
    case 'stop':
    case 'delete':
    case 'del':
    case 'restart':
    case 'reload': {
      const name = verb === 'del' ? 'delete' : verb;
      if (all) {
        return deny(`pm2-${name}-all`,
          `pm2 ${name} all acts on every app under this PM2, not only yours; on a shared server that is every other app too.`,
          name === 'restart' || name === 'reload' ? RESTART_ONE : `Name the app: pm2 ${name} <name>. Check first with pm2 describe <name>.`);
      }
      if (regex) {
        return ask(`pm2-${name}-pattern`,
          `pm2 ${name} with a /pattern/ acts on every app whose name matches, which can be more than you meant.`,
          `Name the app exactly: pm2 ${name} <name>.`);
      }
      if (targets.length === 0) return null;
      if (name === 'stop' || name === 'delete') {
        return ask(`pm2-${name}`,
          name === 'delete'
            ? 'pm2 delete removes this app from PM2; it will not restart and must be started again by hand.'
            : 'pm2 stop takes this app offline until someone starts it again.',
          'Check it is the right process first: pm2 describe <name>.');
      }
      return null;
    }
    case 'flush':
      if (targets.length === 0) {
        return deny('pm2-flush-all', 'pm2 flush empties the logs of every app under this PM2, including the ones someone may need to explain an incident.',
          'Flush one app: pm2 flush <name>.');
      }
      return ask('pm2-flush', 'pm2 flush deletes this app\'s logs. They cannot be recovered.');
    case 'update':
    case 'updatepm2':
      return ask('pm2-update', 'pm2 update restarts the PM2 daemon: it saves, kills and resurrects every app on it.');
    case 'cleardump':
      return ask('pm2-cleardump', 'pm2 cleardump empties the list PM2 restores after a reboot; nothing would come back after one.');
    case 'unstartup':
      return ask('pm2-unstartup', 'pm2 unstartup removes the boot script, so no app under this PM2 starts after a reboot.');
    default:
      return null;
  }
}

function removalTargets(args: Word[]): { recursive: boolean; force: boolean; noPreserveRoot: boolean; targets: Word[] } {
  const { short, long, positional } = flagsOf(args);
  return {
    recursive: short.has('r') || short.has('R') || long.has('recursive'),
    force: short.has('f') || long.has('force'),
    noPreserveRoot: long.has('no-preserve-root'),
    targets: positional,
  };
}

function rmRule(args: Word[], viaXargs: boolean): Finding | null {
  const { recursive, noPreserveRoot, targets } = removalTargets(args);
  if (noPreserveRoot) {
    return deny('rm-no-preserve-root', 'rm --no-preserve-root removes the safety that stops rm -rf / from deleting the whole machine.');
  }
  if (!recursive) return null;
  const system = targets.find((t) => isSystemPath(t.text));
  if (system) {
    return deny('rm-rf-system', `rm -r on ${system.text} deletes a system or home directory the whole machine depends on, with no undo.`,
      'Delete the specific folder you mean, by its full path, and list it first with ls.');
  }
  const emptyVar = targets.find((t) => /^\$[\w{}:-]+\/?\*?$/.test(t.text));
  if (emptyVar) {
    return ask('rm-rf-variable', `rm -r on ${emptyVar.text}; if that variable is empty this becomes rm -rf /.`, 'Use ${VAR:?} so an empty variable stops the command, and list the target first.');
  }
  if (targets.length === 0 && !viaXargs) return null;
  return ask('rm-rf', `rm -r deletes ${targets.length ? texts(targets).slice(0, 3).join(', ') : 'whatever is piped to it'} and everything inside, with no undo.`);
}

function windowsRemoveRule(name: string, args: Word[]): Finding | null {
  const lower = args.map((w) => w.text.toLowerCase());
  const recursive = lower.some((t) => /^-r(e(c(u(r(s(e)?)?)?)?)?)?$/.test(t) || t === '/s');
  if (!recursive) return null;
  // Everything that is not an option: `-Recurse`, `-Force`, and cmd's one-letter `/s` `/q` switches.
  const targets = args.filter((w) => !/^-/.test(w.text) && !/^\/[a-z]$/i.test(w.text));
  const system = targets.find((t) => isSystemPath(t.text));
  if (system) return deny('rm-rf-system', `${name} -Recurse on ${system.text} deletes a system or home directory, with no undo.`);
  return ask('rm-rf', `${name} with -Recurse deletes ${targets.length ? texts(targets).slice(0, 3).join(', ') : 'a folder'} and everything inside, with no undo.`);
}

/** What a pid list from upstream commands or a substitution was made from. */
function pidSource(sources: SimpleCommand[]): 'port' | 'everyone' | 'unknown' {
  for (const src of sources) {
    const words = texts(src.words).map((t) => t.toLowerCase());
    const name = commandName(words[0] ?? '');
    if (name === 'fuser') return 'port';
    if (name === 'lsof' && words.some((w) => /^-[a-z]*i/.test(w) || /^:\d+$/.test(w))) return 'port';
    if ((name === 'ss' || name === 'netstat') && words.length > 0) return 'port';
    if ((name === 'pgrep' || name === 'pidof') && words.slice(1).some((w) => PROCESS_NAMES_EVERYONE_RUNS.has(w.replace(/^-.*$/, '')))) return 'everyone';
    if (name === 'grep' && words.slice(1).some((w) => PROCESS_NAMES_EVERYONE_RUNS.has(w))) return 'everyone';
  }
  return 'unknown';
}

const FIND_OWNER = (port: string): string =>
  `Find the owner first: ss -ltnp 'sport = :${port}' (or lsof -i :${port}), then stop that one process by name.`;

function portIn(sources: SimpleCommand[]): string {
  for (const src of sources) {
    for (const w of src.words) {
      const m = /(?:^|[:=])(\d{2,5})(?:\/(?:tcp|udp))?$/.exec(w.text);
      if (m) return m[1]!;
    }
  }
  return '<port>';
}

function killRule(args: Word[], ctx: Ctx): Finding | null {
  const rest = args.slice();
  // The signal: `-9`, `-KILL`, `-SIGKILL`, `-s KILL`, `-n 9`.
  if (rest[0] && (rest[0].text === '-s' || rest[0].text === '-n')) rest.splice(0, 2);
  else if (rest[0] && /^-[A-Za-z0-9]+$/.test(rest[0].text) && rest[0].text !== '-1') rest.splice(0, 1);
  else if (rest[0] && rest[0].text === '-1' && rest.length > 1) rest.splice(0, 1); // `kill -1 1234` is SIGHUP to 1234
  if (rest[0]?.text === '--') rest.splice(0, 1);
  if (rest.some((w) => w.text === '-l' || w.text === '-L')) return null;

  if (rest.some((w) => w.text === '-1')) {
    return deny('kill-all-processes', 'kill -1 signals every process this user can reach; every app the user runs, not one.');
  }

  const substituted = rest.flatMap((w) => w.subs.flatMap((s) => [...walkCommands(s)]));
  const dynamic = rest.some((w) => w.dynamic) || ctx.viaXargs;
  if (!dynamic) return null;
  const sources = ctx.viaXargs ? [...ctx.upstream, ...substituted] : substituted;
  const source = pidSource(sources);
  if (source === 'port') {
    const port = portIn(sources);
    return deny('kill-port-owner', `This kills whatever process holds port ${port} without saying which one it is. On a shared server it can be another app.`, FIND_OWNER(port));
  }
  if (source === 'everyone') {
    return deny('kill-by-common-name', 'This kills every process with a name every app on the server shares (such as node), not only yours.', RESTART_ONE);
  }
  return ask('kill-unidentified', 'This kills process ids worked out when it runs; nobody has seen which processes those are.',
    'List them first (ps -o pid,cmd -p <pids>) and kill the one you mean by its pid.');
}

function killallRule(name: string, args: Word[]): Finding | null {
  const { short, long, positional } = flagsOf(args, new Set(['-u', '-s', '-U', '-g', '-G', '-t', '-P', '-F', '--signal', '--uid', '--euid']));
  const patterns = texts(positional).map((t) => t.toLowerCase().trim());
  if (patterns.length === 0) {
    if (short.has('u') || short.has('U') || long.has('user')) return ask(`${name}-user`, `${name} -u kills every process of that user.`);
    return null;
  }
  const everyone = patterns.find((p) => PROCESS_NAMES_EVERYONE_RUNS.has(p) || PROCESS_NAMES_EVERYONE_RUNS.has(p.replace(/^\^|\$$/g, '')));
  if (everyone) {
    return deny('kill-by-common-name', `${name} ${everyone} kills every ${everyone} process on the machine; on a shared server, every other app's too.`, RESTART_ONE);
  }
  return ask(name, `${name} kills every process matching "${patterns[0]}", which can include processes that are not yours.`,
    'Find the process first (pgrep -a <pattern>) and stop it by name or pid.');
}

function fuserRule(args: Word[]): Finding | null {
  const { short } = flagsOf(args, new Set(['-n', '-s']));
  if (!short.has('k')) return null;
  const port = portIn([{ words: args, redirects: [], heredoc: null }]);
  return deny('fuser-kill', `fuser -k kills whatever is using ${port === '<port>' ? 'that port or file' : `port ${port}`} without saying which process it is. On a shared server it can be another app.`, FIND_OWNER(port));
}

function systemctlRule(args: Word[]): Finding | null {
  const positional = positionals(args, new Set(['-H', '-M', '--host', '--machine', '-t', '--type', '-s', '--signal', '-p', '--property']));
  const [verbRaw, ...units] = texts(positional);
  const verb = (verbRaw ?? '').toLowerCase();
  if (['reboot', 'poweroff', 'halt', 'kexec', 'rescue', 'emergency', 'isolate', 'suspend', 'hibernate'].includes(verb)) {
    return ask('reboot', `systemctl ${verb} takes the whole machine${verb === 'isolate' ? ' to another target' : ' down'}, and every app on it.`);
  }
  if (!['stop', 'restart', 'kill', 'disable', 'mask', 'try-restart', 'reload-or-restart', 'condrestart', 'force-reload'].includes(verb)) return null;
  return serviceVerdict(verb, units, 'systemctl');
}

function serviceVerdict(verb: string, units: string[], tool: string): Finding | null {
  if (units.length === 0) return null;
  const shared = units.find((u) => SHARED_SERVICES.has(unitBase(u)));
  if (shared) {
    const base = unitBase(shared);
    return deny('stop-shared-service',
      `${tool} ${verb} ${shared} stops ${base === 'pm2' ? 'the PM2 daemon and every app under it' : `${base}, which every app on this server depends on`}.`,
      base === 'nginx' || base === 'caddy' || base === 'apache2' || base === 'httpd'
        ? `Check the config (${base === 'caddy' ? 'caddy validate' : base === 'nginx' ? 'nginx -t' : 'apachectl configtest'}) and reload instead: systemctl reload ${base}.`
        : base === 'pm2' ? RESTART_ONE : undefined);
  }
  return ask('restart-service', `${tool} ${verb} ${units.join(' ')} interrupts that service until it is back.`);
}

function serviceRule(args: Word[]): Finding | null {
  const [unit, verb] = texts(args);
  if (!unit || !verb) return null;
  const v = verb.toLowerCase();
  if (!['stop', 'restart', 'force-reload', 'force-stop'].includes(v)) return null;
  return serviceVerdict(v, [unit], 'service');
}

function windowsServiceRule(name: string, args: Word[]): Finding | null {
  const units = positionals(args, new Set(['-name', '-displayname', '-inputobject'])).map((w) => w.text);
  const named = args.findIndex((w) => /^-name$/i.test(w.text));
  if (named >= 0 && args[named + 1]) units.push(args[named + 1]!.text);
  return serviceVerdict(name.replace('-service', ''), units, name);
}

function dockerRule(args: Word[], viaXargs: boolean): Finding | null {
  // `-f` is deliberately not a value-taking option here: on `docker rm -f web` it is force, and
  // reading it as `--file web` would hide the container name.
  const positional = positionals(args, new Set(['-H', '--host', '--context', '-c', '--config', '-l', '--log-level', '--filter', '-p', '--project-name', '--profile', '--env-file', '-t', '--time']));
  const lowered = texts(positional).map((t) => t.toLowerCase());
  let sub = lowered[0];
  let op = lowered[1];
  const rest = lowered.slice(2);
  let objectWords = positional.slice(2);
  // `docker container rm x` is `docker rm x`.
  if (sub === 'container' && op) { sub = op; op = rest[0]; objectWords = positional.slice(2); }
  const { short, long } = flagsOf(args);
  const force = short.has('f') || long.has('force');
  const dynamic = viaXargs || args.some((w) => w.dynamic);

  if (sub === 'system' && op === 'prune') {
    return deny('docker-system-prune', 'docker system prune deletes every stopped container, unused network and dangling image on the machine, including other apps\', and with --volumes, their data.',
      'Remove the specific container or image you mean: docker rm <name>, docker image rm <image>.');
  }
  if (sub === 'volume' && op === 'prune') {
    return deny('docker-volume-prune', 'docker volume prune deletes every volume no running container is using; a database whose container is stopped right now loses its data.',
      'Remove the one volume you mean: docker volume rm <name>, after docker volume inspect <name>.');
  }
  if (sub === 'volume' && (op === 'rm' || op === 'remove')) return ask('docker-volume-rm', 'docker volume rm deletes the data in that volume, with no undo.');
  if (['container', 'image', 'network', 'builder', 'buildx'].includes(sub ?? '') && op === 'prune') {
    return ask('docker-prune', `docker ${sub} prune removes every unused ${sub} on the machine, not only this app's.`);
  }
  if (sub === 'rm' || sub === 'kill' || sub === 'stop') {
    const targets = sub === positional[0]?.text.toLowerCase() ? positional.slice(1) : objectWords;
    if (dynamic && (force || sub !== 'rm')) {
      return deny('docker-all-containers', `docker ${sub}${force ? ' -f' : ''} on a list worked out at run time (such as $(docker ps -aq)) acts on every container on the machine, including other apps'.`,
        `Name the container: docker ${sub} <name>. List them with docker ps first.`);
    }
    if (dynamic) return ask('docker-rm-many', 'docker rm on a list worked out at run time removes containers nobody has looked at.');
    if (targets.length === 0) return null;
    if (sub === 'rm' && !force) return null;
    return ask(`docker-${sub}`, sub === 'rm' ? 'docker rm -f stops and deletes this container; anything not in a volume is lost.' : `docker ${sub} takes this container offline until someone starts it again.`);
  }
  if ((sub === 'compose' && op === 'down') || (sub === 'down')) {
    if (short.has('v') || long.has('volumes')) return ask('compose-down-volumes', 'docker compose down -v deletes this project\'s volumes, its databases\' data, with no undo.', 'docker compose down (without -v) keeps the volumes.');
  }
  if (sub === 'swarm' && op === 'leave' && force) return ask('docker-swarm-leave', 'docker swarm leave --force removes this node from the swarm, with its services.');
  return null;
}

function composeLegacyRule(args: Word[]): Finding | null {
  return dockerRule([{ text: 'compose', quoted: false, dynamic: false, subs: [] }, ...args], false);
}

function gitRule(args: Word[]): Finding | null {
  // Global options before the subcommand: `git -C dir push`, `git -c k=v push`.
  let i = 0;
  while (i < args.length && args[i]!.text.startsWith('-')) {
    const t = args[i]!.text;
    i += t === '-C' || t === '-c' || t === '--git-dir' || t === '--work-tree' || t === '--namespace' ? 2 : 1;
  }
  const sub = args[i]?.text;
  const rest = args.slice(i + 1);
  const { short, long, positional } = flagsOf(rest, new Set(['-o', '--push-option', '--repo', '--receive-pack', '--exec']));
  const PROTECTED = /^(refs\/heads\/)?(main|master)$/;

  if (sub === 'push') {
    const refspecs = texts(positional).slice(1);
    const plus = refspecs.some((r) => r.startsWith('+'));
    const force = short.has('f') || long.has('force') || plus;
    const lease = long.has('force-with-lease') || long.has('force-if-includes');
    const destinations = refspecs.map((r) => {
      const spec = r.replace(/^\+/, '');
      const colon = spec.lastIndexOf(':');
      return colon >= 0 ? spec.slice(colon + 1) : spec;
    });
    const toProtected = destinations.some((d) => PROTECTED.test(d));
    const deleting = long.has('delete') || short.has('d') || refspecs.some((r) => r.startsWith(':'));
    if (deleting && toProtected) return deny('git-delete-main', 'This deletes the main branch on the remote.');
    if (force && toProtected) {
      return deny('git-force-push-main', 'git push --force to main rewrites shared history; anyone else\'s commits since your last pull are gone from it.',
        'Push to a branch and open a pull request, or use --force-with-lease if you must rewrite your own branch.');
    }
    if (lease && toProtected) return ask('git-force-push-main-lease', 'This force-pushes main (with a lease); it still rewrites shared history.');
    if ((force || lease) && refspecs.length === 0) {
      return ask('git-force-push', 'git push --force without a branch pushes the current branch; if that is main, it rewrites shared history.',
        'Name the branch: git push --force-with-lease origin <branch>.');
    }
    if (long.has('mirror')) return ask('git-push-mirror', 'git push --mirror makes the remote match this repository exactly, deleting any branch that is not here.');
    return null;
  }
  if (sub === 'reset' && long.has('hard')) {
    return ask('git-reset-hard', 'git reset --hard throws away every uncommitted change in this working tree, with no undo.', 'git stash keeps them recoverable.');
  }
  if (sub === 'clean') {
    const dry = short.has('n') || long.has('dry-run');
    if (!dry && (short.has('f') || long.has('force'))) {
      return ask('git-clean', `git clean -f${short.has('d') ? 'd' : ''}${short.has('x') ? 'x' : ''} deletes untracked files${short.has('x') ? ', including ignored ones like .env' : ''}, with no undo.`,
        'See what it would delete first: git clean -n' + (short.has('d') ? 'd' : '') + (short.has('x') ? 'x' : '') + '.');
    }
  }
  return null;
}

function terraformRule(name: string, args: Word[]): Finding | null {
  const positional = positionals(args.filter((w) => !w.text.startsWith('-chdir')));
  const [sub, op] = texts(positional);
  const lower = args.map((w) => w.text.toLowerCase());
  if (sub === 'destroy') return deny('terraform-destroy', `${name} destroy deletes every resource in this state; servers, databases, everything it manages.`, `Run ${name} plan -destroy to see what it would delete, and remove one resource from the configuration instead.`);
  if (sub === 'apply' && lower.some((t) => t === '-destroy' || t === '--destroy')) return deny('terraform-destroy', `${name} apply -destroy deletes every resource in this state.`, `Run ${name} plan -destroy first.`);
  if (sub === 'state' && op === 'rm') return ask('terraform-state-rm', `${name} state rm forgets a resource; the next apply may try to create it again beside the real one.`);
  if (sub === 'workspace' && op === 'delete') return ask('terraform-workspace-delete', `${name} workspace delete removes a whole state.`);
  return null;
}

function kubectlRule(args: Word[]): Finding | null {
  const positional = positionals(args, new Set(['-n', '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '-s', '--server', '-l', '--selector', '-f', '--filename', '-o', '--output', '--field-selector', '-c', '--container', '--grace-period', '--timeout']));
  const [verb, resource] = texts(positional).map((t) => t.toLowerCase());
  const { short, long } = flagsOf(args);
  if (verb === 'delete') {
    if (resource && /^(ns|namespaces?)(\/.*)?$/.test(resource)) return deny('kubectl-delete-namespace', 'Deleting a namespace deletes everything in it: every deployment, service, secret and volume claim.', 'Delete the one resource you mean: kubectl delete <kind> <name> -n <namespace>.');
    if (long.has('all') || short.has('A') || long.has('all-namespaces')) return deny('kubectl-delete-all', 'kubectl delete --all deletes every resource of that kind, not one.', 'Name the resource: kubectl delete <kind> <name>.');
    return ask('kubectl-delete', 'kubectl delete removes this resource from the cluster.');
  }
  if (verb === 'drain') return ask('kubectl-drain', 'kubectl drain evicts every pod from that node.');
  return null;
}

function awsRule(args: Word[]): Finding | null {
  const positional = positionals(args, new Set(['--region', '--profile', '--output', '--endpoint-url', '--query', '--bucket', '--key']));
  const [service, op] = texts(positional).map((t) => t.toLowerCase());
  const { long } = flagsOf(args);
  if (service === 's3' && op === 'rb') {
    return long.has('force')
      ? deny('aws-s3-rb-force', 'aws s3 rb --force deletes every object in the bucket and then the bucket, with no undo.')
      : ask('aws-s3-rb', 'aws s3 rb deletes the bucket.');
  }
  if (service === 's3' && op === 'rm' && long.has('recursive')) return ask('aws-s3-rm-recursive', 'aws s3 rm --recursive deletes every object under that prefix.');
  if (service === 'ec2' && op === 'terminate-instances') return deny('aws-terminate-instances', 'aws ec2 terminate-instances destroys those servers and their local disks, with no undo.', 'Stop the instance instead (aws ec2 stop-instances) until you are sure.');
  if (service === 'rds' && (op === 'delete-db-instance' || op === 'delete-db-cluster')) return deny('aws-rds-delete', 'This deletes a database server and, without a final snapshot, its data.');
  if (service === 'dynamodb' && op === 'delete-table') return deny('aws-dynamodb-delete-table', 'This deletes a table and all its data.');
  if (op?.startsWith('delete-')) return ask('aws-delete', `aws ${service} ${op} deletes a cloud resource.`);
  return null;
}

function gcloudRule(args: Word[]): Finding | null {
  const words = texts(positionals(args)).map((t) => t.toLowerCase());
  if (words[0] === 'projects' && words[1] === 'delete') return deny('gcloud-project-delete', 'gcloud projects delete schedules the whole project, and everything in it, for deletion.');
  if (words.includes('delete')) return ask('gcloud-delete', 'This deletes a cloud resource.');
  return null;
}

/** SQL handed to a database client on the command line. */
function sqlRule(sql: string, tool: string): Finding | null {
  if (/\bdrop\s+(database|schema|table|owned)\b/i.test(sql) || /\bdropDatabase\s*\(|\.drop\s*\(\s*\)/.test(sql)) {
    return deny('sql-drop', `${tool} is being asked to DROP a database, schema or table; the data goes with it.`, 'Take a backup first (pg_dump / mysqldump), and run destructive SQL by hand.');
  }
  if (/\btruncate\b/i.test(sql)) return ask('sql-truncate', `${tool} is being asked to TRUNCATE a table, deleting every row.`);
  if (/\bdelete\s+from\s+[\w."`]+\s*(;|$)/i.test(sql.trim())) return ask('sql-delete-all', `${tool} is being asked to DELETE every row of a table (no WHERE).`);
  // Two independent tests, not one pattern with `[\s\S]*` between them: that backtracked to 212 ms
  // on 100 KB of repeated ALTER TABLE (measured).
  if (/\bdrop\s+column\b/i.test(sql) && /\balter\s+table\b/i.test(sql)) return ask('sql-drop-column', 'This drops a column and its data.');
  if (/\bflushall\b|\bflushdb\b/i.test(sql)) return deny('redis-flush', 'This deletes every key in Redis.');
  return null;
}

function dbClientRule(name: string, args: Word[], stdinScripts: string[]): Finding | null {
  const sql: string[] = [...stdinScripts];
  for (let i = 0; i < args.length; i += 1) {
    const t = args[i]!.text;
    const next = args[i + 1]?.text;
    if (name === 'psql' && (t === '-c' || t === '--command') && next !== undefined) sql.push(next);
    else if (name === 'psql' && t.startsWith('--command=')) sql.push(t.slice(10));
    else if ((name === 'mysql' || name === 'mariadb') && (t === '-e' || t === '--execute') && next !== undefined) sql.push(next);
    else if ((name === 'mysql' || name === 'mariadb') && t.startsWith('--execute=')) sql.push(t.slice(10));
    else if ((name === 'mysql' || name === 'mariadb') && /^-e./.test(t)) sql.push(t.slice(2));
    else if ((name === 'mongosh' || name === 'mongo') && t === '--eval' && next !== undefined) sql.push(next);
    else if (name === 'sqlite3' && i > 0 && !t.startsWith('-')) sql.push(t);
    else if (name === 'redis-cli' && /^(flushall|flushdb)$/i.test(t)) sql.push(t);
  }
  for (const text of sql) {
    const finding = sqlRule(text, name);
    if (finding) return finding;
  }
  return null;
}

function frameworkDbRule(name: string, args: Word[]): Finding | null {
  const words = texts(args).map((t) => t.toLowerCase());
  if (name === 'prisma') {
    if (words[0] === 'migrate' && words[1] === 'reset') return deny('prisma-migrate-reset', 'prisma migrate reset drops the database and recreates it empty.', 'prisma migrate deploy applies pending migrations without dropping anything.');
    if (words[0] === 'db' && words[1] === 'push' && words.includes('--force-reset')) return deny('prisma-force-reset', 'prisma db push --force-reset drops the database and recreates it empty.');
    if (words[0] === 'db' && words[1] === 'push' && words.includes('--accept-data-loss')) return ask('prisma-data-loss', 'prisma db push --accept-data-loss applies schema changes that delete data.');
  }
  if ((name === 'rails' || name === 'rake') && words.some((w) => /^db:(drop|reset|purge|schema:load)(:all)?$/.test(w))) return deny('rails-db-drop', 'This drops or wipes the database.');
  if (name === 'php' && words[0] === 'artisan' && words.some((w) => /^(migrate:(fresh|reset|refresh)|db:wipe)$/.test(w))) return deny('artisan-db-wipe', 'This drops every table in the database.');
  if ((name === 'python' || name === 'python3') && words.some((w) => w.endsWith('manage.py')) && words.includes('flush')) return ask('django-flush', 'manage.py flush deletes every row in the database.');
  if (name === 'dropdb') return deny('sql-drop', 'dropdb deletes a database and all its data.', 'Take a backup first with pg_dump.');
  if (name === 'mysqladmin' && words.includes('drop')) return deny('sql-drop', 'mysqladmin drop deletes a database and all its data.');
  return null;
}

const HARMLESS_DEVICES = /^\/dev\/(null|zero|full|random|urandom|stdout|stderr|stdin|tty|fd\/\d+)$/;
const BLOCK_DEVICE = /^\/dev\/(sd|hd|vd|xvd|nvme|mmcblk|disk|mapper\/|md|dm-|loop)/;

function diskRule(name: string, args: Word[]): Finding | null {
  if (/^mkfs(\..+)?$/.test(name) || name === 'mke2fs' || name === 'mkswap' || name === 'wipefs') {
    return deny('format-disk', `${name} erases the filesystem on that device.`);
  }
  if (name === 'dd') {
    const of = args.find((w) => w.text.startsWith('of='));
    if (of && of.text.slice(3).startsWith('/dev/') && !HARMLESS_DEVICES.test(of.text.slice(3))) {
      return deny('dd-device', `dd of=${of.text.slice(3)} writes straight over a disk, destroying what is on it.`);
    }
  }
  if (name === 'shred' && args.some((w) => w.text.startsWith('/dev/'))) return deny('format-disk', 'shred on a device destroys everything on it.');
  if (['fdisk', 'sfdisk', 'gdisk', 'sgdisk', 'parted', 'cfdisk'].includes(name)) {
    const lower = texts(args).map((t) => t.toLowerCase());
    if (lower.some((t) => t === '-l' || t === '--list' || t === 'print' || t === '-p')) return null;
    return ask('partition-disk', `${name} changes the partition table of a disk.`);
  }
  if (['format-volume', 'clear-disk', 'initialize-disk'].includes(name)) return deny('format-disk', `${name} erases a disk.`);
  return null;
}

function firewallRule(name: string, args: Word[]): Finding | null {
  const words = texts(args);
  const lower = words.map((t) => t.toLowerCase());
  if (name === 'iptables' || name === 'ip6tables') {
    // Case matters: -F flushes, -f matches fragments.
    if (words.some((t) => t === '-F' || t === '--flush')) {
      return deny('firewall-flush', `${name} -F deletes every firewall rule, exposing every service on the machine.`, `List rules with ${name} -S and delete the one you mean with -D.`);
    }
    const p = words.findIndex((t) => t === '-P' || t === '--policy');
    if (p >= 0 && /^(drop|reject)$/i.test(words[p + 2] ?? '')) return deny('firewall-default-drop', `${name} -P … DROP drops all traffic by default; including your SSH session.`);
    if (words.some((t) => t === '-X')) return ask('firewall-delete-chain', `${name} -X deletes firewall chains.`);
  }
  if (name === 'nft' && lower.includes('flush') && lower.includes('ruleset')) return deny('firewall-flush', 'nft flush ruleset deletes every firewall rule.');
  if (name === 'ufw') {
    const verb = lower.find((t) => !t.startsWith('-'));
    if (verb === 'disable' || verb === 'reset') return deny('firewall-disable', `ufw ${verb} turns the firewall off, exposing every service on the machine.`, 'Allow or remove one rule instead: ufw allow <port>, ufw delete allow <port>.');
    if (verb === 'enable') return ask('firewall-enable', 'ufw enable can cut off your own SSH session if port 22 is not allowed. Check ufw show added first.');
    if (verb === 'default' && lower.includes('deny')) return ask('firewall-default-deny', 'Changing the default policy can cut off traffic every app depends on.');
    if (verb === 'delete') return ask('firewall-delete', 'This removes a firewall rule.');
  }
  return null;
}

function permissionsRule(name: string, args: Word[]): Finding | null {
  const { short, long, positional } = flagsOf(args, new Set(['--reference', '--from']));
  const recursive = short.has('R') || long.has('recursive');
  const words = positional;
  const targets = name === 'chmod' || name === 'chown' || name === 'chgrp' ? words.slice(1) : words;
  const system = targets.find((t) => isSystemPath(t.text));
  if (system && (recursive || name === 'chmod')) {
    return deny(`${name}-system`, `${name}${recursive ? ' -R' : ''} on ${system.text} changes ownership or permissions the whole system depends on; SSH and sudo can stop working.`);
  }
  if (name === 'chmod' && recursive && /^(0?777|a\+rwx|o\+w|ugo\+rwx)$/.test(words[0]?.text ?? '')) {
    return ask('chmod-world-writable', 'chmod -R 777 makes every file here writable by every user on the machine.');
  }
  return null;
}

function rebootRule(name: string, args: Word[]): Finding | null {
  const words = texts(args);
  if (name === 'shutdown' && words.some((w) => w === '-c' || w.toLowerCase() === '/a')) return null;
  if (name === 'init' || name === 'telinit') {
    if (words[0] === '0' || words[0] === '6') return ask('reboot', `${name} ${words[0]} takes the whole machine down, and every app on it.`);
    return null;
  }
  return ask('reboot', `${name} takes the whole machine down, and every app on it.`);
}

function windowsKillRule(name: string, args: Word[], ctx: Ctx): Finding | null {
  const lower = texts(args).map((t) => t.toLowerCase());
  if (name === 'taskkill') {
    const im = lower.findIndex((t) => t === '/im');
    const image = im >= 0 ? (lower[im + 1] ?? '').replace(/\.exe$/, '').replace(/\*$/, '') : '';
    if (image && PROCESS_NAMES_EVERYONE_RUNS.has(image)) return deny('kill-by-common-name', `taskkill /IM ${lower[im + 1]} kills every ${image} process on the machine, not only yours.`);
    if (image) return ask('taskkill', `taskkill /IM kills every process named ${lower[im + 1]}.`);
    return null;
  }
  // Stop-Process
  const n = lower.findIndex((t) => t === '-name' || t === '-processname');
  const target = n >= 0 ? lower[n + 1] ?? '' : '';
  if (target && PROCESS_NAMES_EVERYONE_RUNS.has(target.replace(/\*$/, ''))) return deny('kill-by-common-name', `Stop-Process -Name ${target} stops every ${target} process on the machine, not only yours.`);
  if (target) return ask('stop-process', `Stop-Process -Name stops every process named ${target}.`);
  if (lower.some((t) => t === '-id')) return null;
  // Piped: `Get-Process node | Stop-Process`.
  const upstream = ctx.upstream.flatMap((s) => texts(s.words).map((t) => t.toLowerCase()));
  if (upstream.some((t) => PROCESS_NAMES_EVERYONE_RUNS.has(t))) return deny('kill-by-common-name', 'This stops every process with a name every app shares (such as node).');
  return ask('stop-process', 'Stop-Process on processes chosen at run time; nobody has seen which.');
}

function publishRule(name: string, args: Word[]): Finding | null {
  const sub = texts(args)[0]?.toLowerCase();
  if (args.some((w) => w.text === '--dry-run')) return null;
  if ((name === 'npm' || name === 'pnpm' || name === 'yarn') && (sub === 'publish' || sub === 'unpublish')) {
    return ask('package-publish', `${name} ${sub} changes a public package for everyone who installs it, and cannot be quietly undone.`, `${name} publish --dry-run shows what would be published.`);
  }
  if ((name === 'cargo' && sub === 'publish') || (name === 'twine' && sub === 'upload') || (name === 'gem' && sub === 'push') || ((name === 'vsce' || name === 'ovsx') && sub === 'publish')) {
    return ask('package-publish', `${name} ${sub} publishes a package for everyone, and cannot be quietly undone.`);
  }
  return null;
}

function miscRule(name: string, args: Word[]): Finding | null {
  const words = texts(args);
  if (name === 'crontab' && words.some((w) => /^-[a-z]*r/.test(w)) && !words.some((w) => /^-[a-z]*i/.test(w))) {
    return deny('crontab-remove', 'crontab -r deletes every scheduled job for this user, without asking.', 'crontab -l to see them, crontab -e to remove one.');
  }
  if (name === 'mv' && words.filter((w) => !w.startsWith('-')).slice(0, -1).some((w) => isSystemPath(w))) {
    return deny('mv-system', 'This moves a system or home directory out from under everything that uses it.');
  }
  if (name === 'find') {
    const firstExpr = words.findIndex((w) => /^[-(!]/.test(w));
    const roots = (firstExpr < 0 ? words : words.slice(0, firstExpr));
    const execRm = words.findIndex((w, i) => (w === '-exec' || w === '-execdir') && /^(rm|shred)$/.test(commandName(words[i + 1] ?? '')));
    const destructive = words.includes('-delete') || execRm >= 0;
    if (destructive && roots.some((r) => isSystemPath(r))) return deny('rm-rf-system', 'find … -delete on a system or home directory deletes everything it matches across the machine.');
    // `find … -exec rm -rf {} +` removes whole directories, as many as match.
    if (execRm >= 0 && words.slice(execRm + 2).some((w) => /^-[a-zA-Z]*[rR]/.test(w))) {
      return ask('rm-rf', 'find … -exec rm -r deletes every directory it matches, and everything inside them, with no undo.', 'Run the find without -exec first to see what it matches.');
    }
  }
  if (name === 'userdel' && words.some((w) => w === '-r' || w === '--remove')) return ask('userdel', 'userdel -r deletes the user and their home directory.');
  if (name === 'helm' && (words[0] === 'uninstall' || words[0] === 'delete')) return ask('helm-uninstall', 'helm uninstall removes the release and its resources from the cluster.');
  if ((name === 'pulumi' || name === 'cdk') && words[0] === 'destroy') return deny('terraform-destroy', `${name} destroy deletes every resource in the stack.`);
  if ((name === 'apachectl' || name === 'apache2ctl') && /^(stop|graceful-stop|restart)$/i.test(words[0] ?? '')) return deny('stop-shared-service', `apachectl ${words[0]} stops the web server every site on this machine uses.`, 'apachectl configtest, then apachectl graceful.');
  if (name === 'nginx' && words.some((w, i) => w === '-s' && /^(stop|quit)$/.test(words[i + 1] ?? ''))) return deny('stop-shared-service', 'nginx -s stop takes down every site this nginx serves.', 'nginx -t, then nginx -s reload.');
  if (name === 'caddy' && words[0] === 'stop') return deny('stop-shared-service', 'caddy stop takes down every site this Caddy serves.', 'caddy validate, then caddy reload.');
  if (name === 'kill-port') return deny('kill-port-owner', 'kill-port kills whatever process holds the port without saying which. On a shared server it can be another app.', FIND_OWNER(words[words.length - 1] ?? '<port>'));
  return null;
}

/** Redirections that write over a disk, or reboot the kernel. */
function redirectRule(cmd: SimpleCommand): Finding | null {
  for (const r of cmd.redirects) {
    if (!r.target || !r.op.includes('>')) continue;
    const t = r.target.text;
    if (BLOCK_DEVICE.test(t)) return deny('dd-device', `Writing to ${t} overwrites the disk directly.`);
    if (t === '/proc/sysrq-trigger') return deny('sysrq', 'Writing to /proc/sysrq-trigger can reboot or halt the machine instantly.');
  }
  return null;
}

// ── Putting it together ──────────────────────────────────────────────────────────────────────────

/** A script piped into a program that reads one from stdin: `echo 'pm2 kill' | ssh host`, `cat <<EOF | bash`. */
/** The words of an upstream pipeline stage with sudo, env, nohup, `{` and the like stripped. */
function upstreamWords(stage: SimpleCommand): Word[] {
  return unwrap(stage, { dialect: 'sh', depth: 0, upstream: [], viaXargs: false }).words;
}

function stdinScriptFor(upstream: SimpleCommand[], cmd: SimpleCommand): string[] {
  const out: string[] = [];
  if (cmd.heredoc !== null) out.push(cmd.heredoc);
  for (const r of cmd.redirects) if (r.op === '<<<' && r.target) out.push(r.target.text);
  const prev = upstream[upstream.length - 1];
  if (prev) {
    // `sudo echo '…' | sh`, `{ echo '…' | sh; }`: look past wrappers to the command that prints.
    const words = upstreamWords(prev);
    const name = commandName(words[0]?.text ?? '');
    if (name === 'echo' || name === 'printf') out.push(words.slice(1).filter((w) => !/^-[neE]+$/.test(w.text)).map((w) => w.text).join(' ').replace(/\\n/g, '\n'));
    if (name === 'cat' && prev.heredoc !== null) out.push(prev.heredoc);
  }
  return out;
}

function ruleFor(cmd: SimpleCommand, words: Word[], ctx: Ctx): Finding | null {
  const first = words[0];
  if (!first) return null;
  const name = commandName(first.text);
  const args = words.slice(1);
  const ps = ctx.dialect === 'powershell';

  // `/etc/init.d/nginx stop` is `service nginx stop`.
  if (/\/init\.d\/[^/]+$/.test(first.text.replace(/\\/g, '/'))) return serviceRule([{ ...first, text: name }, ...args]);

  switch (name) {
    case 'pm2': return pm2Rule(args);
    case 'rm':
      if (ps) return windowsRemoveRule('Remove-Item', args) ?? rmRule(args, ctx.viaXargs);
      return rmRule(args, ctx.viaXargs);
    case 'remove-item': case 'ri': case 'del': case 'erase': case 'rd':
      return windowsRemoveRule(name, args);
    case 'rmdir':
      return ps || args.some((w) => /^\/s$/i.test(w.text)) ? windowsRemoveRule(name, args) : null;
    case 'kill':
      if (ps && args.some((w) => /^-(name|processname|id)$/i.test(w.text))) return windowsKillRule('stop-process', args, ctx);
      return killRule(args, ctx);
    case 'killall': case 'pkill': return killallRule(name, args);
    case 'fuser': return fuserRule(args);
    case 'systemctl': return systemctlRule(args);
    case 'service': return serviceRule(args);
    case 'stop-service': case 'restart-service': return windowsServiceRule(name, args);
    case 'docker': case 'podman': return dockerRule(args, ctx.viaXargs);
    case 'docker-compose': case 'podman-compose': return composeLegacyRule(args);
    case 'git': return gitRule(args);
    case 'terraform': case 'tofu': return terraformRule(name, args);
    case 'kubectl': case 'oc': return kubectlRule(args);
    case 'aws': return awsRule(args);
    case 'gcloud': return gcloudRule(args);
    case 'psql': case 'mysql': case 'mariadb': case 'mongosh': case 'mongo': case 'sqlite3': case 'redis-cli':
      return dbClientRule(name, args, stdinScriptFor(ctx.upstream, cmd));
    case 'prisma': case 'rails': case 'rake': case 'php': case 'python': case 'python3': case 'dropdb': case 'mysqladmin':
      return frameworkDbRule(name, args);
    case 'iptables': case 'ip6tables': case 'nft': case 'ufw': return firewallRule(name, args);
    case 'chmod': case 'chown': case 'chgrp': return permissionsRule(name, args);
    case 'reboot': case 'shutdown': case 'poweroff': case 'halt': case 'init': case 'telinit':
    case 'restart-computer': case 'stop-computer':
      return rebootRule(name, args);
    case 'taskkill': case 'stop-process': case 'spps': return windowsKillRule(name === 'spps' ? 'stop-process' : name, args, ctx);
    case 'npm': case 'pnpm': case 'yarn': case 'cargo': case 'twine': case 'gem': case 'vsce': case 'ovsx':
      return publishRule(name, args);
    default:
      return diskRule(name, args) ?? miscRule(name, args);
  }
}

function worse(a: Finding | null, b: Finding | null): Finding | null {
  if (!a) return b;
  if (!b) return a;
  return RANK[b.verdict] > RANK[a.verdict] ? b : a;
}

/**
 * The worst finding in a script, and whatever stopped it being read completely.
 *
 * `depth` bounds the recursion: every nested script (`$(...)`, `bash -c`, `ssh host '…'`) was parsed
 * at one level deeper, and the parser refuses past MAX_DEPTH, so a command built to nest forever
 * comes back as "could not read", never as a stack overflow in a hook the agent is waiting on.
 */
function analyseScript(script: Script, depth: number): { finding: Finding | null; uncertain: string[] } {
  let finding: Finding | null = null;
  const uncertain = [...script.uncertain];
  const take = (inner: { finding: Finding | null; uncertain: string[] }): void => {
    finding = worse(finding, inner.finding);
    uncertain.push(...inner.uncertain);
  };

  for (const pipeline of script.pipelines) {
    for (let s = 0; s < pipeline.stages.length; s += 1) {
      const stage = pipeline.stages[s]!;
      const ctx: Ctx = { dialect: script.dialect, depth, upstream: pipeline.stages.slice(Math.max(0, s - UPSTREAM_MAX), s), viaXargs: false };

      // Substitutions run first, whatever the command around them is.
      for (const word of [...stage.words, ...stage.redirects.flatMap((r) => (r.target ? [r.target] : []))]) {
        for (const sub of word.subs) take(analyseScript(sub, depth + 1));
      }
      finding = worse(finding, redirectRule(stage));

      const unwrapped = unwrap(stage, ctx);
      if (unwrapped.opaque) {
        finding = worse(finding, ask('unreadable', `This runs ${unwrapped.opaque}. blast-guard cannot tell what it does, so a person should look.`));
      }
      for (const inner of unwrapped.scripts) take(analyseScript(inner, depth + 1));

      if (unwrapped.words.length > 0) {
        // A command whose name is only known at run time (`$CMD kill`, `$(echo pm2) kill`).
        if (unwrapped.words[0]!.dynamic) uncertain.push('a command whose name is only known when it runs');
        if (unwrapped.words[1]?.dynamic && SUBCOMMAND_TOOLS.has(commandName(unwrapped.words[0]!.text))) {
          uncertain.push('a subcommand only known when it runs');
        }
        finding = worse(finding, ruleFor(stage, unwrapped.words, { ...ctx, viaXargs: unwrapped.viaXargs }));
      }
    }
  }
  return { finding, uncertain };
}

const FORK_BOMB = /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/;

/**
 * Classify one command line. Pure: no I/O, no environment, the same answer every time.
 *
 * `dialect` is how the command will be run: `sh` (bash, zsh, sh — the default) or `powershell`,
 * which changes what a backtick and a brace mean.
 */
export function classifyCommand(command: string, options: { dialect?: Dialect } = {}): Classification {
  const dialect = options.dialect ?? 'sh';
  if (typeof command !== 'string' || command.trim() === '') {
    return { verdict: 'allow', rule: 'none', reason: 'There is no command to check.' };
  }
  const text = command.length > MAX_LENGTH ? command.slice(0, MAX_LENGTH) : command;
  if (FORK_BOMB.test(text)) return deny('fork-bomb', 'This is a fork bomb: it starts processes until the machine stops responding.');

  const script = parse(text, dialect);
  const { finding, uncertain } = analyseScript(script, 0);
  if (command.length > MAX_LENGTH) uncertain.push('a command too long to read in full');

  let result = finding;
  // The whole command, not the part that was read: a tail past the read limit is exactly what
  // nobody has looked at.
  if (uncertain.length > 0 && DANGER_WORDS.test(command) && (!result || result.verdict === 'allow')) {
    result = ask('unreadable', `blast-guard could not read this command completely (${[...new Set(uncertain)].slice(0, 2).join('; ')}) and it mentions a command that can take a server down, so a person should look.`);
  }
  if (result) return result;
  return { verdict: 'allow', rule: 'none', reason: 'Nothing in this command matched a guard rule.' };
}
