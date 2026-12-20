/**
 * `blast-guard`: stop an AI agent running a command that takes a shared server down.
 *
 *   blast-guard check "<command>"     print the verdict; exit 0 allow, 1 ask, 2 deny
 *   blast-guard hook [--claude|--cursor]   answer an agent's pre-command hook on stdin
 *   blast-guard install [--claude] [--cursor] [--user|--project]
 *   blast-guard uninstall [--claude] [--cursor] [--user|--project]
 *
 * No account, no network, no files read beyond the settings it is asked to edit. The hook path is
 * the hot one (it runs before every shell command an agent proposes), so this module imports only
 * Node built-ins and the classifier, and ships as one bundled file.
 *
 * Nothing the guard sees is written down. A blocked command can carry a password in a connection
 * string, and a log of them would be a file of secrets nobody asked for.
 */

import { realpathSync, existsSync } from 'node:fs';
import { classifyCommand, SEATBELT_NOTE } from './classify';
import { answerHook, MAX_HOOK_INPUT, type Protocol } from './hook';
import { currentPlace, installGuard, uninstallGuard, type Agent, type Scope } from './install';

const HELP = `blast-guard: stops an AI agent running a command that would take a shared server down

  blast-guard check "<command>"           Print allow / ask / deny and why. Exit 0, 1 or 2.
      --json                               Print the result as JSON.
      --powershell                         Read the command as PowerShell rather than sh.
  blast-guard install [agent] [scope]     Add the guard to an agent's hooks (merges; keeps a .bak).
  blast-guard uninstall [agent] [scope]   Remove only the guard's own hook.
      agent:  --claude (default) and/or --cursor
      scope:  --user (default, every project) or --project (this folder, this machine)
  blast-guard hook [--claude|--cursor]    What the installed hook runs: reads the agent's JSON on stdin.

${SEATBELT_NOTE}
`;

/** The script the hook command should run: this CLI's own bin/blast-guard.mjs, resolved. */
export function cliEntry(argv1: string | undefined = process.argv[1]): string {
  if (!argv1 || !existsSync(argv1)) throw new Error('Could not tell where blast-guard is installed. Install it with `npm install -g blast-guard` and run install from it.');
  const real = realpathSync(argv1);
  if (!/blast-guard\.mjs$/i.test(real)) {
    throw new Error(`blast-guard is running from ${real}, not from its bin/blast-guard.mjs, so there is no stable path to put in a hook. Install it with \`npm install -g blast-guard\` and run install from it.`);
  }
  return real;
}

function agentsFrom(flags: Set<string>): Agent[] {
  const agents: Agent[] = [];
  if (flags.has('--claude')) agents.push('claude');
  if (flags.has('--cursor')) agents.push('cursor');
  return agents.length > 0 ? agents : ['claude'];
}

function scopeFrom(flags: Set<string>): Scope {
  if (flags.has('--project') && flags.has('--user')) throw new Error('Choose one of --user and --project.');
  return flags.has('--project') ? 'project' : 'user';
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    size += buf.length;
    // Past the bound, stop collecting: the answer for an oversized payload is "a person decides"
    // either way, and holding a gigabyte in memory to reach it helps nobody.
    if (size > MAX_HOOK_INPUT) return 'x'.repeat(MAX_HOOK_INPUT + 1);
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const EXIT: Record<'allow' | 'ask' | 'deny', number> = { allow: 0, ask: 1, deny: 2 };

export async function cmdGuard(argv: string[], io: { out: (s: string) => void; err: (s: string) => void } = {
  out: (s) => process.stdout.write(s),
  err: (s) => process.stderr.write(s),
}): Promise<number> {
  const [sub, ...rest] = argv;

  if (sub === 'check') {
    // Options only before the command, so a command's own flags (`rm -rf`) are never taken for ours.
    const flags = new Set<string>();
    let i = 0;
    while (i < rest.length && ['--json', '--powershell', '--'].includes(rest[i]!)) {
      if (rest[i] === '--') { i += 1; break; }
      flags.add(rest[i]!);
      i += 1;
    }
    const words = rest.slice(i);
    if (words.length === 0) { io.err('Give the command to check: blast-guard check "pm2 kill"\n'); return 64; }
    const command = words.join(' ');
    const result = classifyCommand(command, { dialect: flags.has('--powershell') ? 'powershell' : 'sh' });
    if (flags.has('--json')) {
      io.out(`${JSON.stringify(result)}\n`);
    } else {
      const word = { allow: 'ALLOW', ask: 'ASK', deny: 'DENY' }[result.verdict];
      io.out(`${word}  ${result.reason}\n`);
      if (result.saferAlternative) io.out(`       Instead: ${result.saferAlternative}\n`);
      if (result.verdict !== 'allow') io.out(`       rule: ${result.rule}\n`);
      io.out(`\n${SEATBELT_NOTE}\n`);
    }
    return EXIT[result.verdict];
  }

  if (sub === 'hook') {
    const flags = new Set(rest);
    const protocol: Protocol | undefined = flags.has('--cursor') ? 'cursor' : flags.has('--claude') ? 'claude' : undefined;
    if (process.stdin.isTTY) {
      io.err('blast-guard hook reads an agent\'s hook JSON on stdin; it is what `blast-guard install` sets up. To check a command yourself: blast-guard check "<command>"\n');
      return 64;
    }
    const answer = answerHook(await readStdin(), protocol);
    if (answer.stdout) io.out(`${answer.stdout}\n`);
    return answer.exitCode;
  }

  if (sub === 'install' || sub === 'uninstall') {
    const flags = new Set(rest);
    const scope = scopeFrom(flags);
    const place = currentPlace();
    let code = 0;
    for (const agent of agentsFrom(flags)) {
      const label = agent === 'claude' ? 'Claude Code' : 'Cursor';
      try {
        if (sub === 'install') {
          const result = installGuard({ agent, scope, place, entry: cliEntry() });
          if (result.status === 'unchanged') io.out(`${label}: already installed in ${result.path}. Nothing changed.\n`);
          else {
            io.out(`${label}: guard installed in ${result.path}\n`);
            if (result.backup) io.out(`  the file as it was is in ${result.backup}\n`);
            io.out(agent === 'claude'
              ? '  Start a new Claude Code session (or open /hooks) for it to take effect.\n'
              : '  Restart Cursor if it does not pick the hook up.\n');
          }
        } else {
          const result = uninstallGuard({ agent, scope, place });
          if (result.status === 'absent') io.out(`${label}: no blast-guard hook in ${result.path}. Nothing changed.\n`);
          else io.out(`${label}: guard removed from ${result.path}${result.backup ? ` (the file as it was is in ${result.backup})` : ''}\n`);
        }
      } catch (err) {
        io.err(`${label}: ${err instanceof Error ? err.message : String(err)}\n`);
        code = 1;
      }
    }
    if (sub === 'install' && code === 0) io.out(`\nTry it: blast-guard check "pm2 kill"\n${SEATBELT_NOTE}\n`);
    return code;
  }

  io.out(HELP);
  return sub === undefined || sub === 'help' || sub === '--help' || sub === '-h' ? 0 : 64;
}
