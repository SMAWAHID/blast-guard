import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { answerHook, MAX_HOOK_INPUT } from '../src/hook';
import { bundleCli } from './bundle';

/**
 * The hook protocols, fed the payloads the agents actually send.
 *
 * Payload shapes are the documented ones (Claude Code: code.claude.com/docs/en/hooks, PreToolUse;
 * Cursor: beforeShellExecution in .cursor/hooks.json), with every field the docs list — including
 * the ones the guard ignores, because a parser that only works on the fields it wants is one an
 * extra field breaks.
 */

const claudePayload = (command: string, tool = 'Bash') => JSON.stringify({
  session_id: 'abc123',
  prompt_id: '550e8400-e29b-41d4-a716-446655440000',
  transcript_path: '/home/user/.claude/projects/x/transcript.jsonl',
  cwd: '/home/user/my-project',
  permission_mode: 'default',
  hook_event_name: 'PreToolUse',
  tool_name: tool,
  tool_input: { command, description: 'Run it', timeout: 120000, run_in_background: false },
  tool_use_id: 'toolu_01ABC123',
});

const cursorPayload = (command: string) => JSON.stringify({
  conversation_id: 'c1',
  generation_id: 'g1',
  hook_event_name: 'beforeShellExecution',
  workspace_roots: ['/home/user/my-project'],
  command,
  cwd: '/home/user/my-project',
  sandbox: false,
});

describe('Claude Code PreToolUse', () => {
  it('denies pm2 kill, with the reason and the narrower command for Claude to read', () => {
    const answer = answerHook(claudePayload('pm2 kill'), 'claude');
    expect(answer.exitCode).toBe(0);
    const out = JSON.parse(answer.stdout);
    expect(out.hookSpecificOutput.hookEventName).toBe('PreToolUse');
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.hookSpecificOutput.permissionDecisionReason).toMatch(/^blast-guard: pm2 kill stops the PM2 daemon/);
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('pm2 restart <name>');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('not a sandbox');
  });

  it('asks a person about pm2 save', () => {
    const out = JSON.parse(answerHook(claudePayload('pm2 save'), 'claude').stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
  });

  it('says nothing about a safe command, so Claude Code\'s own permission prompt still applies', () => {
    // Never "allow": that would skip the prompt the person configured.
    expect(answerHook(claudePayload('pm2 restart api'), 'claude')).toEqual({ stdout: '', exitCode: 0 });
    expect(answerHook(claudePayload('git commit -m "pm2 kill"'), 'claude')).toEqual({ stdout: '', exitCode: 0 });
  });

  it('ignores tools that do not run a command', () => {
    const read = JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/etc/passwd' } });
    expect(answerHook(read, 'claude')).toEqual({ stdout: '', exitCode: 0 });
  });

  it('reads the PowerShell tool as PowerShell', () => {
    const out = JSON.parse(answerHook(claudePayload('Get-Process node | Stop-Process', 'PowerShell'), 'claude').stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('asks rather than passing when the payload cannot be read', () => {
    for (const input of ['', 'not json', '[]', '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":42}}', 'x'.repeat(MAX_HOOK_INPUT + 1)]) {
      const out = JSON.parse(answerHook(input, 'claude').stdout);
      expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
    }
  });
});

describe('Cursor beforeShellExecution', () => {
  it('denies with the messages Cursor shows', () => {
    const out = JSON.parse(answerHook(cursorPayload('sudo systemctl restart nginx'), 'cursor').stdout);
    expect(out.permission).toBe('deny');
    expect(out.user_message).toMatch(/nginx/);
    expect(out.agent_message).toBe(out.user_message);
  });

  it('asks about rm -rf on a project folder', () => {
    expect(JSON.parse(answerHook(cursorPayload('rm -rf dist'), 'cursor').stdout).permission).toBe('ask');
  });

  it('always answers with valid JSON — Cursor blocks on anything else', () => {
    expect(JSON.parse(answerHook(cursorPayload('ls -la'), 'cursor').stdout)).toEqual({ permission: 'allow' });
    expect(JSON.parse(answerHook('garbage', 'cursor').stdout).permission).toBe('ask');
  });
});

describe('protocol detection when no flag is given', () => {
  it('tells the two apart by their payloads', () => {
    expect(JSON.parse(answerHook(claudePayload('pm2 kill')).stdout).hookSpecificOutput.permissionDecision).toBe('deny');
    expect(JSON.parse(answerHook(cursorPayload('pm2 kill')).stdout).permission).toBe('deny');
  });
});

describe('the hook as an agent runs it: a bundle, JSON on stdin', () => {
  let dir = '';
  let entry = '';
  beforeAll(async () => { ({ dir, entry } = await bundleCli()); });
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  const run = (args: string[], input?: string) => spawnSync(process.execPath, [entry, ...args], { input, encoding: 'utf8' });

  it('denies a Claude Code Bash call over stdin and exits 0, as the protocol asks', () => {
    const result = run(['hook', '--claude'], claudePayload("ssh ubuntu@203.0.113.10 'pm2 kill && pm2 save'"));
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout).hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('is silent for a safe Claude Code call', () => {
    const result = run(['hook', '--claude'], claudePayload('npm test'));
    expect(result.status).toBe(0);
    expect(result.stdout).toBe('');
  });

  it('answers Cursor over stdin', () => {
    const result = run(['hook', '--cursor'], cursorPayload('docker system prune -af'));
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({ permission: 'deny' });
  });

  it('guard check exits 0 / 1 / 2 and keeps the command\'s own flags', () => {
    expect(run(['check', 'pm2 restart api']).status).toBe(0);
    expect(run(['check', 'pm2 save']).status).toBe(1);
    expect(run(['check', 'pm2 kill']).status).toBe(2);
    // Unquoted: `-rf` must reach the classifier, not be eaten as an option.
    expect(run(['check', 'rm', '-rf', '/']).status).toBe(2);
    const json = run(['check', '--json', 'pm2 kill']);
    expect(JSON.parse(json.stdout)).toMatchObject({ verdict: 'deny', rule: 'pm2-kill' });
  });
});
