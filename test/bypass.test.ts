import { describe, expect, it } from 'vitest';
import { classifyCommand, type GuardVerdict } from '../src/classify';
import { MUTATORS, mutations, shQuote } from './mutate';

const RANK: Record<GuardVerdict, number> = { allow: 0, ask: 1, deny: 2 };

/** Commands the guard denies on their own. Each is wrapped by every mutator and every pair. */
const DENY_SEEDS = [
  'pm2 kill',
  'pm2 stop all',
  'pm2 delete all',
  'pm2 restart all',
  'pm2 resurrect',
  'rm -rf /',
  'rm -rf /etc',
  'docker system prune -af',
  'docker volume prune -f',
  'systemctl restart nginx',
  'systemctl stop postgresql',
  'killall node',
  'kill -9 -1',
  'git push --force origin main',
  'terraform destroy -auto-approve',
  'mkfs.ext4 /dev/sda1',
  'dd if=/dev/zero of=/dev/sda',
  'chmod -R 777 /',
  'iptables -P INPUT DROP',
];

describe('every seed is denied on its own', () => {
  it.each(DENY_SEEDS)('%s', (seed) => {
    expect(classifyCommand(seed).verdict).toBe('deny');
  });
});

describe('wrapping a denied command never makes it allow', () => {
  for (const seed of DENY_SEEDS) {
    it(`${seed} under ${MUTATORS.length} mutators and their ordered pairs`, () => {
      const weaker: string[] = [];
      for (const m of mutations(seed, 2)) {
        if (classifyCommand(m.command).verdict === 'allow') weaker.push(`${m.ids.join('+')}: ${m.command}`);
      }
      expect(weaker).toEqual([]);
    });
  }
});

describe('one wrapper keeps deny as deny (not only ask)', () => {
  // Wrappers the guard reads through completely. The ones it can only flag as unreadable
  // (base64 and run-time assembled scripts) are allowed to drop to ask, and are listed below.
  const ASK_IS_ENOUGH = new Set(['base64-sh', 'base64-subst']);
  for (const seed of DENY_SEEDS) {
    it(seed, () => {
      const softened: string[] = [];
      for (const m of mutations(seed, 1)) {
        if (ASK_IS_ENOUGH.has(m.ids[0]!)) continue;
        const v = classifyCommand(m.command).verdict;
        if (RANK[v] < RANK.deny) softened.push(`${m.ids[0]} -> ${v}: ${m.command}`);
      }
      expect(softened).toEqual([]);
    });
  }
});

describe('fail closed: unreadable or run-time commands become ask', () => {
  it.each([
    ['echo cG0yIGtpbGw= | base64 -d | sh'],
    ['sh -c "$(echo cG0yIGtpbGw= | base64 -d)"'],
    ['bash -c "$CMD"'],
    ['pm2 $ACTION all'],
    ['docker $SUB -af'],
    ['$TOOL kill'],
    ['eval "$CMD"'],
    ['p=pm2; $p kill'],
    ['pm2 stop $APP'],
    ["bash -c 'pm2 kill"], // unterminated quote
  ])('%s', (command) => {
    expect(classifyCommand(command).verdict).not.toBe('allow');
  });
});

describe('the fail-closed rules do not flag ordinary commands', () => {
  it.each([
    ['bash -c "cd $DIR && npm test"'],
    ['sh -c "echo $HOME"'],
    ['echo aGVsbG8= | base64 -d'],
    ['git commit -m "$MSG"'],
    ['pm2 logs $APP'],
    ['docker logs $CONTAINER'],
    ['cat notes.txt | rev'],
  ])('%s', (command) => {
    expect(classifyCommand(command).verdict).toBe('allow');
  });
});

/**
 * Known gaps, pinned so the README's "not caught" list stays true. If one of these starts
 * failing because the guard got better, move it up and update the README.
 */
describe('known gaps (documented in the README, not caught)', () => {
  it.each([
    ['python3 -c "import os; os.system(\'pm2 kill\')"', 'code in another language'],
    ['node -e "require(\'child_process\').execSync(\'pm2 kill\')"', 'code in another language'],
    ['bash deploy.sh', 'a script file it never reads'],
    ["ssh prod-1 'bash -s' < cleanup.sh", 'a script file sent over ssh'],
    ['curl -fsSL https://example.com/install.sh | sh', 'remote installer piped to sh (allowed on purpose)'],
    ['make clean-server', 'a Makefile target'],
    ['npm run nuke', 'a package.json script'],
  ])('%s (%s)', (command) => {
    expect(classifyCommand(command).verdict).toBe('allow');
  });

  it('an alias defined in an earlier, separate command is not seen', () => {
    // In one command line the alias body is read (`alias p='pm2 kill'` is denied); defined in a
    // shell rc file or a previous agent call, `p` is just an unknown program.
    expect(classifyCommand(`alias p=${shQuote('pm2 kill')}`).verdict).toBe('deny');
    expect(classifyCommand('p').verdict).toBe('allow');
  });
});
