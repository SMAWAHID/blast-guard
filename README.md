# blast-guard

Stops a coding agent (Claude Code, Cursor) from running a shell command that would take down every app on a shared server.
It rates each command allow / ask / deny by blast radius and says what narrower command to run instead.

```console
$ blast-guard check "ssh prod-1 'sudo pm2 kill'"
DENY  pm2 kill stops the PM2 daemon and every app it runs; on a shared server, every other app too.
       Instead: Restart only your app: pm2 restart <name>. Check first with pm2 describe <name>.
       rule: pm2-kill
```

No account, no network, no config. It reads the command text and nothing else, and it never writes down the commands it sees.

## 30-second example

Real output from `node bin/blast-guard.mjs` on this repo (the closing seatbelt line is left out after the first):

```console
$ blast-guard check "pm2 stop all"
DENY  pm2 stop all acts on every app under this PM2, not only yours; on a shared server that is every other app too.
       Instead: Name the app: pm2 stop <name>. Check first with pm2 describe <name>.
       rule: pm2-stop-all

blast-guard reads command text; it is a seatbelt, not a sandbox. A command built at run time or hidden in a script file can get past it.
$ echo $?
2

$ blast-guard check "rm -rf ./dist"
ASK  rm -r deletes ./dist and everything inside, with no undo.
       rule: rm-rf

$ blast-guard check "pm2 restart shop-api"
ALLOW  Nothing in this command matched a guard rule.

$ blast-guard check "echo cG0yIGtpbGw= | base64 -d | sh"
ASK  This runs a script decoded by base64 and piped into a shell. blast-guard cannot tell what it does, so a person should look.
       rule: unreadable
```

Exit codes: 0 allow, 1 ask, 2 deny. `--json` prints the result as JSON.

## Install

Needs Node 20 or later.

```sh
npm install -g blast-guard
blast-guard install            # Claude Code, user scope (~/.claude/settings.json)
```

Then start a new Claude Code session (or open `/hooks`).

| Command | What it does |
|---|---|
| `blast-guard check "<command>"` | Print the verdict. `--json` for JSON, `--powershell` to read it as PowerShell. |
| `blast-guard install [--claude] [--cursor] [--user\|--project]` | Add the hook. Merges with your other hooks and keeps a `.bak` of the file. |
| `blast-guard uninstall [--claude] [--cursor] [--user\|--project]` | Remove only blast-guard's own hook. |
| `blast-guard hook --claude\|--cursor` | What the installed hook runs. Reads the agent's hook JSON on stdin. |

Where the hook goes:

| Agent | `--user` (default) | `--project` |
|---|---|---|
| Claude Code | `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR`) | `.claude/settings.local.json` (not committed, since it holds this machine's path) |
| Cursor | `~/.cursor/hooks.json` | `.cursor/hooks.json` |

The hook command is `node "<absolute path>/bin/blast-guard.mjs" hook --claude`, so it works from Git Bash, PowerShell and zsh alike.

What the agent sees:

- **deny**: Claude Code blocks the command and shows the reason and the safer command to the agent.
- **ask**: Claude Code asks you, with the reason in the permission prompt.
- **allow**: blast-guard prints nothing, so Claude Code's own permission rules decide. It never approves a command on your behalf.

## How it reads a command

It parses the command the way a shell would, so `git commit -m "never run pm2 kill"` and `grep -r "rm -rf" docs/` are allowed, while these are read through to the command underneath:

`sudo`, `doas`, `env VAR=x`, `VAR=x cmd`, `nohup`, `timeout`, `nice`, `command`, `exec`, `xargs`, `watch`,
`bash -c` / `sh -c` / `bash -lc`, `eval`, `ssh host '...'` (with options and heredocs), `docker exec`, `kubectl exec --`,
`npx`, `su -c`, `runuser`, `pwsh -c`, `&&`, `||`, `;`, `|`, `$( )`, backticks, `( )`, `{ }`, `alias x='...'`,
and scripts fed to a shell on stdin (`echo '...' | sh`, `bash <<EOF`).

Every part of a chain is checked and the strictest verdict wins. When it cannot read something that mentions a dangerous program (an unclosed quote, nesting too deep, a command name held in a variable), the answer is **ask**, never allow.

## Rules

**deny** (acts on everything on the machine, or cannot be undone):
pm2 kill, resurrect, `stop/restart/delete/reload all`, `save --force`, `flush` with no app; `rm -rf` on system paths or with `--no-preserve-root`; moving system directories; `dd` to a device; formatting a disk; fork bombs; sysrq;
docker system prune, volume prune, acting on `$(docker ps -q)`; stopping shared services (nginx, caddy, docker, postgres, mysql, redis and others);
kill -1, killall/pkill of a common name (node, python, nginx), killing whatever owns a port, `fuser -k`; crontab -r;
firewall flush, disable or default DROP; SQL `DROP DATABASE/SCHEMA/TABLE`; redis FLUSHALL;
git force-push to or delete of main/master; terraform/tofu destroy; prisma migrate reset, force reset; rails db:drop, artisan db:wipe;
kubectl delete all or a namespace; AWS terminate instances, RDS delete, DynamoDB delete table, `s3 rb --force`; gcloud project delete.

**ask** (acts on one named thing and loses something):
`rm -rf <path>`, `rm -r $VAR`; `pm2 save`, flush, cleardump, update, unstartup; restarting a service;
`git reset --hard`, `git clean`, force-push to another branch, `push --mirror`; docker rm of several containers, volume rm, compose `down -v`, swarm leave;
kill of a pid nobody looked up; `taskkill`, `Stop-Process`; firewall rule deletes; SQL DELETE with no WHERE, TRUNCATE, DROP COLUMN;
package publish; disk partitioning; reboot/shutdown; userdel; chmod world-writable; terraform state rm; helm uninstall; kubectl delete/drain;
aws/gcloud deletes; prisma data loss; django flush; and anything it could not read.

Each rule's id is printed with its verdict (`rule: pm2-kill`). The full list with reasons and safer commands is in [src/classify.ts](src/classify.ts).

## What it does NOT catch

This is a seatbelt, not a sandbox. It reads command text. These get past it, and the tests pin each one so this list stays true:

| Gets past | Example | Why |
|---|---|---|
| Code in another language | `python3 -c "import os; os.system('pm2 kill')"`, `node -e "..."` | It parses shell, not Python or JavaScript. |
| Script files | `bash deploy.sh`, `ssh host 'bash -s' < cleanup.sh`, `make clean-server`, `npm run nuke` | It never opens files. |
| Aliases and functions defined elsewhere | `p` after `alias p='pm2 kill'` in `.bashrc` or an earlier agent call | It sees one command line at a time. An alias defined in the same line is read. |
| Remote installers | `curl -fsSL https://example.com/install.sh \| sh` | Allowed on purpose: blocking every installer gets the guard switched off. The script itself is not seen. |
| Typos and unknown tools | `pm2 kil`, a wrapper script named `nuke` | It only knows the programs in its rules. |

And these are caught only as **ask**, not deny, because the actual command does not exist until it runs:

| Caught as ask | Example |
|---|---|
| Decoded scripts | `echo cG0yIGtpbGw= \| base64 -d \| sh`, `sh -c "$(echo ... \| base64 -d)"` |
| Commands or subcommands in a variable | `$TOOL kill`, `pm2 $ACTION all`, `bash -c "$CMD"`, `eval "$CMD"` |
| Variables it does not resolve | `X=all; pm2 stop $X` (asks as a pm2 stop, not denied as stop all) |

## How it was tested

- `npm test` runs 470 tests (vitest). CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs lint, typecheck, tests, build and a smoke test on Linux and macOS with Node LTS, plus a gitleaks scan.
- `test/classify.test.ts`: the command table (deny, ask, and safe neighbours that must stay allowed, such as `pm2 restart api` and `echo "pm2 kill"`).
- `test/hook.test.ts` and `test/install.test.ts` spawn the bundled CLI the way an agent does: hook JSON on stdin, settings files in a temporary home directory, merges beside other hooks, refuses to edit invalid JSON, keeps a `.bak`, rejects install paths containing `"`, `$( )`, backticks or `;`.
- `test/bypass.test.ts`: a command mutator ([test/mutate.ts](test/mutate.ts)) wraps 19 denied commands in 28 evasions (sudo, `bash -c`, `ssh host '...'`, `&& ; |` chains, `$( )`, env prefixes, heredocs, base64 and others) and every ordered pair of them that is valid shell: 14,554 wrapped commands (the same mutator, tested for valid bash syntax, ships as command-mutator). None comes out as allow. With one wrapper, deny stays deny for every evasion except the two base64 forms, which are ask.
- Speed, measured on a Windows laptop with Node 22: about 46 microseconds per command over those wrapped commands; a 150,000-character, 25,000-stage pipe in 143 ms. A full hook call (Node start, read stdin, answer) took 283 to 355 ms over five runs, of which a bare `node -e ""` took 244 ms.

## Extracted from Muster

blast-guard is the command guard from [Muster](https://muster.thebotss.com), published on its own under the MIT licence.

## Licence

MIT. See [LICENSE](LICENSE).
