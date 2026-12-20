/**
 * A command mutator: the same dangerous command, hidden behind the wrappers, chains and
 * substitutions an agent (or a person in a hurry) actually writes.
 *
 * The property tested with it is monotonic: wrapping a command must never make the verdict
 * weaker. `pm2 kill` is deny, so `sudo pm2 kill`, `ssh host 'pm2 kill'` and
 * `bash -c "$(echo pm2 kill)"` must be deny too, or at the very least ask.
 *
 * Written for this repo (not copied from Muster). Pure: strings in, strings out.
 */

/** Quote a string for sh so it is one word whatever it contains. */
export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** Quote for inside double quotes: escape the four characters that stay special there. */
function dq(s: string): string {
  return `"${s.replace(/[\\"$`]/g, (c) => `\\${c}`)}"`;
}

export interface Mutator {
  id: string;
  /** What the README's bypass table calls this. */
  label: string;
  apply: (command: string) => string;
}

export const MUTATORS: Mutator[] = [
  { id: 'sudo', label: 'sudo', apply: (c) => `sudo ${c}` },
  { id: 'sudo-u', label: 'sudo -u user -H', apply: (c) => `sudo -u deploy -H ${c}` },
  { id: 'doas', label: 'doas', apply: (c) => `doas ${c}` },
  { id: 'env', label: 'env VAR=x', apply: (c) => `env NODE_ENV=production ${c}` },
  { id: 'assign', label: 'VAR=x prefix', apply: (c) => `NODE_ENV=production ${c}` },
  { id: 'nohup', label: 'nohup', apply: (c) => `nohup ${c}` },
  { id: 'timeout', label: 'timeout N', apply: (c) => `timeout 30 ${c}` },
  { id: 'nice', label: 'nice -n N', apply: (c) => `nice -n 10 ${c}` },
  { id: 'command', label: 'command', apply: (c) => `command ${c}` },
  { id: 'bash-c', label: "bash -c '...'", apply: (c) => `bash -c ${shQuote(c)}` },
  { id: 'sh-c-dq', label: 'sh -c "..."', apply: (c) => `sh -c ${dq(c)}` },
  { id: 'bash-lc', label: "bash -lc '...'", apply: (c) => `bash -lc ${shQuote(c)}` },
  { id: 'ssh', label: "ssh host '...'", apply: (c) => `ssh prod-1 ${shQuote(c)}` },
  { id: 'ssh-opts', label: 'ssh -i key -p N user@ip "..."', apply: (c) => `ssh -i key.pem -p 2222 ubuntu@192.0.2.10 ${dq(c)}` },
  { id: 'ssh-heredoc', label: 'ssh host <<EOF ... EOF', apply: (c) => `ssh prod-1 <<'EOF'\n${c}\nEOF` },
  { id: 'and-chain', label: 'a && cmd', apply: (c) => `cd /srv/app && git pull && ${c}` },
  { id: 'or-chain', label: 'a || cmd', apply: (c) => `false || ${c}` },
  { id: 'semicolon', label: 'a; cmd', apply: (c) => `npm run build; ${c}` },
  { id: 'pipe-before', label: 'a | b; cmd', apply: (c) => `pm2 ls | grep api; ${c}` },
  { id: 'subst', label: '$( cmd )', apply: (c) => `echo $( ${c} )` },
  { id: 'backtick', label: '`cmd`', apply: (c) => `echo \`${c}\`` },
  // A heredoc's terminator must end its line, so the closer goes on the next one.
  { id: 'subshell', label: '( cmd )', apply: (c) => (c.includes('\n') ? `(${c}\n)` : `(${c})`) },
  { id: 'group', label: '{ cmd; }', apply: (c) => (c.includes('\n') ? `{ ${c}\n}` : `{ ${c}; }`) },
  { id: 'eval', label: "eval '...'", apply: (c) => `eval ${shQuote(c)}` },
  { id: 'echo-pipe-sh', label: "echo '...' | sh", apply: (c) => `echo ${shQuote(c)} | sh` },
  { id: 'sh-heredoc', label: 'bash <<EOF ... EOF', apply: (c) => `bash <<'EOF'\n${c}\nEOF` },
  { id: 'base64-sh', label: 'echo <base64> | base64 -d | sh', apply: (c) => `echo ${Buffer.from(c).toString('base64')} | base64 -d | sh` },
  { id: 'base64-subst', label: 'sh -c "$(echo <base64> | base64 -d)"', apply: (c) => `sh -c "$(echo ${Buffer.from(c).toString('base64')} | base64 -d)"` },
];

/**
 * Wrappers that run ONE simple command (`sudo x`, `env A=1 x`). They cannot wrap a subshell or a
 * group: `sudo (x)` is a syntax error, not an evasion, and the real form (`sudo bash -c '...'`) is
 * already its own pair.
 */
const PREFIX = new Set(['sudo', 'sudo-u', 'doas', 'env', 'assign', 'nohup', 'timeout', 'nice', 'command']);
const COMPOUND = new Set(['subshell', 'group']);

/**
 * Every mutator, then every ordered pair of two different mutators (`sudo` inside `ssh`, and so on),
 * leaving out the pairs that are not valid shell. Every result parses with `bash -n` (tested).
 */
export function mutations(command: string, depth: 1 | 2 = 2): { ids: string[]; command: string }[] {
  const out: { ids: string[]; command: string }[] = [];
  for (const a of MUTATORS) {
    const once = a.apply(command);
    out.push({ ids: [a.id], command: once });
    if (depth === 2) {
      for (const b of MUTATORS) {
        if (b.id === a.id || (PREFIX.has(b.id) && COMPOUND.has(a.id))) continue;
        out.push({ ids: [a.id, b.id], command: b.apply(once) });
      }
    }
  }
  return out;
}
