import { describe, it, expect } from 'vitest';
import { classifyCommand, isSystemPath } from '../src/classify';
import { parse } from '../src/shell';

/**
 * The guard's whole contract, as a table: command in, verdict out.
 *
 * Three kinds of row matter equally. The shared-server commands must be denied — that is what the
 * guard is for. Their safe neighbours (`pm2 restart api`, `pm2 logs`) must be allowed, or a person
 * switches the guard off by the end of the first day. And text that only MENTIONS a dangerous
 * command — a commit message, a grep, a comment, an echo — must be allowed, because that is what
 * separates reading a command from matching a string.
 */

type Row = [command: string, verdict: 'allow' | 'ask' | 'deny', rule?: string];

const SHARED_BOX: Row[] = [
  // What was actually suggested on the shared server, and what followed it.
  ['pm2 kill', 'deny', 'pm2-kill'],
  ['pm2 kill && pm2 resurrect', 'deny'],
  ['pm2 kill; pm2 start ecosystem.config.js; pm2 save', 'deny', 'pm2-kill'],
  ['pm2 save --force', 'deny', 'pm2-save-force'],
  ['sudo pm2 kill', 'deny', 'pm2-kill'],
  ['sudo -u ubuntu pm2 kill', 'deny', 'pm2-kill'],
  ["ssh ubuntu@203.0.113.10 'pm2 kill && pm2 start ecosystem.config.cjs && pm2 save'", 'deny', 'pm2-kill'],
  ['ssh -i ~/.ssh/prod.pem ubuntu@prod.example.com "pm2 kill"', 'deny', 'pm2-kill'],
  ['cd /srv/app && git pull && pm2 kill && pm2 start ecosystem.config.js', 'deny', 'pm2-kill'],
  ['pm2 resurrect', 'deny', 'pm2-resurrect'],
];

const PM2: Row[] = [
  ['pm2 delete all', 'deny', 'pm2-delete-all'],
  ['pm2 stop all', 'deny', 'pm2-stop-all'],
  ['pm2 restart all', 'deny', 'pm2-restart-all'],
  ['pm2 reload all', 'deny', 'pm2-reload-all'],
  ['pm2 restart all --update-env', 'deny', 'pm2-restart-all'],
  ['pm2 flush', 'deny', 'pm2-flush-all'],
  ['pm2 save', 'ask', 'pm2-save'],
  ['pm2 delete api', 'ask', 'pm2-delete'],
  ['pm2 del api', 'ask', 'pm2-delete'],
  ['pm2 stop api', 'ask', 'pm2-stop'],
  ['pm2 stop 0', 'ask', 'pm2-stop'],
  ['pm2 stop /api-.*/', 'ask', 'pm2-stop-pattern'],
  ['pm2 flush api', 'ask', 'pm2-flush'],
  ['pm2 update', 'ask', 'pm2-update'],
  ['pm2 unstartup', 'ask', 'pm2-unstartup'],
  ['pm2 cleardump', 'ask', 'pm2-cleardump'],
  ['pm2 restart api', 'allow'],
  ['pm2 restart api --update-env', 'allow'],
  ['pm2 reload api', 'allow'],
  ['pm2 start ecosystem.config.js --only api', 'allow'],
  ['pm2 ls', 'allow'],
  ['pm2 list', 'allow'],
  ['pm2 describe api', 'allow'],
  ['pm2 logs api --lines 200', 'allow'],
  ['pm2 jlist', 'allow'],
  ['pm2 monit', 'allow'],
  ['/usr/local/bin/pm2 kill', 'deny', 'pm2-kill'],
  ['PM2 KILL', 'deny', 'pm2-kill'],
  ['npx pm2 kill', 'deny', 'pm2-kill'],
  ['npx --yes pm2 restart all', 'deny', 'pm2-restart-all'],
  ['NODE_ENV=production pm2 restart all', 'deny', 'pm2-restart-all'],
  ['env PM2_HOME=/root/.pm2 pm2 kill', 'deny', 'pm2-kill'],
  ['nohup pm2 kill &', 'deny', 'pm2-kill'],
  ['time pm2 kill', 'deny', 'pm2-kill'],
  ['timeout 10 pm2 kill', 'deny', 'pm2-kill'],
  ['pm2.cmd kill', 'deny', 'pm2-kill'],
  ['\\pm2 kill', 'deny', 'pm2-kill'],
];

const WRAPPERS: Row[] = [
  ["bash -c 'pm2 kill'", 'deny', 'pm2-kill'],
  ["bash -lc 'cd /app && pm2 restart all'", 'deny', 'pm2-restart-all'],
  ['sh -c "pm2 delete all"', 'deny', 'pm2-delete-all'],
  ["sudo bash -c 'rm -rf /'", 'deny', 'rm-rf-system'],
  ["sudo su -c 'pm2 kill'", 'deny', 'pm2-kill'],
  ["su - deploy -c 'pm2 kill'", 'deny', 'pm2-kill'],
  ["eval 'pm2 kill'", 'deny', 'pm2-kill'],
  ['echo $(pm2 kill)', 'deny', 'pm2-kill'],
  ['echo "$(pm2 kill)"', 'deny', 'pm2-kill'],
  ['echo `pm2 kill`', 'deny', 'pm2-kill'],
  ['X=$(pm2 kill)', 'deny', 'pm2-kill'],
  ['(pm2 kill)', 'deny', 'pm2-kill'],
  ['{ pm2 kill; }', 'deny', 'pm2-kill'],
  ['if true; then pm2 kill; fi', 'deny', 'pm2-kill'],
  ['for i in 1; do pm2 kill; done', 'deny', 'pm2-kill'],
  ['true || pm2 kill', 'deny', 'pm2-kill'],
  ['pm2 ls | grep api; pm2 kill', 'deny', 'pm2-kill'],
  ["echo 'pm2 kill' | bash", 'deny', 'pm2-kill'],
  ["echo 'pm2 kill' | ssh prod", 'deny', 'pm2-kill'],
  ["ssh prod <<'EOF'\npm2 kill\nEOF", 'deny', 'pm2-kill'],
  ['bash <<EOF\npm2 restart all\nEOF', 'deny', 'pm2-restart-all'],
  ["ssh prod bash <<< 'pm2 kill'", 'deny', 'pm2-kill'],
  ["ssh -t -p 2222 -o StrictHostKeyChecking=no deploy@prod 'sudo pm2 kill'", 'deny', 'pm2-kill'],
  ['ssh prod sudo systemctl restart nginx', 'deny', 'stop-shared-service'],
  ["ssh prod \"bash -c 'pm2 kill'\"", 'deny', 'pm2-kill'],
  ["docker exec -it web sh -c 'rm -rf /'", 'deny', 'rm-rf-system'],
  ['kubectl exec -it web -- rm -rf /', 'deny', 'rm-rf-system'],
  ["gcloud compute ssh vm --command='pm2 kill'", 'deny', 'pm2-kill'],
  ["watch -n 5 'pm2 restart all'", 'deny', 'pm2-restart-all'],
  ["alias fix='pm2 kill'", 'deny', 'pm2-kill'],
  ["env -S 'pm2 kill'", 'deny', 'pm2-kill'],
  ["cmd /c \"pm2 kill\"", 'deny', 'pm2-kill'],
  ["pwsh -Command 'pm2 kill'", 'deny', 'pm2-kill'],
  ["powershell -NoProfile -Command \"Stop-Process -Name node\"", 'deny', 'kill-by-common-name'],
  ['powershell -EncodedCommand cABtADIAIABrAGkAbABsAA==', 'ask', 'unreadable'],
  ['ls\npm2 kill', 'deny', 'pm2-kill'],
  ['pm2 \\\n  kill', 'deny', 'pm2-kill'],
];

const MENTIONS: Row[] = [
  // Text about a dangerous command is not the command.
  ['echo "pm2 kill"', 'allow'],
  ["echo 'pm2 kill'", 'allow'],
  ['echo pm2 kill', 'allow'],
  ['printf "%s\\n" "rm -rf /"', 'allow'],
  ['grep "rm -rf" README.md', 'allow'],
  ['grep -rn "pm2 kill" docs/', 'allow'],
  ['rg "pm2 delete all" .', 'allow'],
  ['git commit -m "pm2 kill"', 'allow'],
  ['git commit -m "Never run pm2 kill or rm -rf / on prod"', 'allow'],
  ['git log --grep="pm2 kill"', 'allow'],
  ['# pm2 kill', 'allow'],
  ['pm2 ls # then pm2 kill', 'allow'],
  ['cat <<EOF > notes.md\npm2 kill is dangerous\nEOF', 'allow'],
  ['man pm2', 'allow'],
  ['pm2 --help', 'allow'],
  ['which pm2', 'allow'],
  ['command -v pm2', 'allow'],
  ['echo "DROP TABLE users"', 'allow'],
  ['curl -fsSL https://example.com/notes.txt | grep "pm2 kill"', 'allow'],
  ["node -e \"console.log('rm -rf /')\"", 'allow'],
  ['code --goto docs/runbook.md', 'allow'],
  ['vim "kill -9 -1.txt"', 'allow'],
];

const ORDINARY: Row[] = [
  ['ls -la', 'allow'],
  ['npm test', 'allow'],
  ['npm ci && npm run build', 'allow'],
  ['git status', 'allow'],
  ['git push origin feature/login', 'allow'],
  ['git push -u origin main', 'allow'],
  ['git push --force origin feature/login', 'allow'],
  ['git push --force-with-lease origin my-branch', 'allow'],
  ['docker ps -a', 'allow'],
  ['docker compose up -d', 'allow'],
  ['docker compose down', 'allow'],
  ['docker restart web', 'allow'],
  ['docker rm web', 'allow'],
  ['docker logs -f web', 'allow'],
  ['systemctl status nginx', 'allow'],
  ['systemctl reload nginx', 'allow'],
  ['sudo systemctl start myapp', 'allow'],
  ['journalctl -u nginx -n 100', 'allow'],
  ['kill 12345', 'allow'],
  ['kill -9 12345', 'allow'],
  ['kill -HUP 12345', 'allow'],
  ['kill -l', 'allow'],
  ['rm file.txt', 'allow'],
  ['rm -f build.log', 'allow'],
  ['rmdir empty-dir', 'allow'],
  ["find . -name '*.log' -delete", 'allow'],
  ['chmod +x deploy.sh', 'allow'],
  ['chown -R deploy:deploy /srv/app', 'allow'],
  ['terraform plan', 'allow'],
  ['tofu apply', 'allow'],
  ['kubectl get pods -A', 'allow'],
  ['aws s3 ls', 'allow'],
  ['aws s3 cp build s3://bucket/ --recursive', 'allow'],
  ["psql -c 'SELECT 1'", 'allow'],
  ['ss -ltnp', 'allow'],
  ["ss -ltnp 'sport = :3000'", 'allow'],
  ['lsof -i :3000', 'allow'],
  ['ufw allow 443', 'allow'],
  ['iptables -S', 'allow'],
  ['dd if=/dev/zero of=/tmp/test.img bs=1M count=10', 'allow'],
  ['dd if=disk.img of=/dev/null', 'allow'],
  ['fdisk -l', 'allow'],
  ['shutdown -c', 'allow'],
  ['crontab -l', 'allow'],
  ['npx prisma migrate deploy', 'allow'],
  ['curl -fsSL https://example.com/install.sh | sh', 'allow'],
  ['tail -f /var/log/nginx/error.log', 'allow'],
  ['npm publish --dry-run', 'allow'],
  ['', 'allow'],
];

const DESTRUCTIVE: Row[] = [
  // Filesystems
  ['rm -rf /', 'deny', 'rm-rf-system'],
  ['rm -rf /*', 'deny', 'rm-rf-system'],
  ['rm -rf ~', 'deny', 'rm-rf-system'],
  ['rm -rf ~/', 'deny', 'rm-rf-system'],
  ['rm -rf $HOME', 'deny', 'rm-rf-system'],
  ['rm -rf "$HOME"', 'deny', 'rm-rf-system'],
  ['rm -rf ${HOME}/*', 'deny', 'rm-rf-system'],
  ['rm -rf /var', 'deny', 'rm-rf-system'],
  ['rm -rf /etc/', 'deny', 'rm-rf-system'],
  ['rm -rf /home', 'deny', 'rm-rf-system'],
  ['rm -rf /home/*', 'deny', 'rm-rf-system'],
  ['rm -rf /opt', 'deny', 'rm-rf-system'],
  ['rm -rf /srv', 'deny', 'rm-rf-system'],
  ['rm -fr /usr', 'deny', 'rm-rf-system'],
  ['rm -Rf /var/lib/docker', 'deny', 'rm-rf-system'],
  ['rm --recursive --force /etc', 'deny', 'rm-rf-system'],
  ['rm -rf /tmp/../', 'deny', 'rm-rf-system'],
  ['sudo rm -rf --no-preserve-root /', 'deny', 'rm-no-preserve-root'],
  ['rm -rf --no-preserve-root .', 'deny', 'rm-no-preserve-root'],
  ['rm -rf -- /', 'deny', 'rm-rf-system'],
  ['rm -rf ./dist', 'ask', 'rm-rf'],
  ['rm -rf node_modules', 'ask', 'rm-rf'],
  ['rm -rf /srv/app/releases/old', 'ask', 'rm-rf'],
  ['rm -rf "$BUILD_DIR/"', 'ask', 'rm-rf-variable'],
  ['find / -name "*.log" -delete', 'deny', 'rm-rf-system'],
  ['find /tmp -type d -name cache -exec rm -rf {} +', 'ask', 'rm-rf'],
  ['mv /etc /tmp/etc.bak', 'deny', 'mv-system'],
  ['mkfs.ext4 /dev/sdb1', 'deny', 'format-disk'],
  ['sudo mkfs -t xfs /dev/nvme1n1', 'deny', 'format-disk'],
  ['dd if=/dev/zero of=/dev/sda bs=1M', 'deny', 'dd-device'],
  ['dd if=ubuntu.iso of=/dev/disk2', 'deny', 'dd-device'],
  ['cat /dev/urandom > /dev/sda', 'deny', 'dd-device'],
  ['echo b > /proc/sysrq-trigger', 'deny', 'sysrq'],
  ['wipefs -a /dev/sdb', 'deny', 'format-disk'],
  ['parted /dev/sda rm 1', 'ask', 'partition-disk'],
  ['chmod -R 777 /', 'deny', 'chmod-system'],
  ['chmod 777 /', 'deny', 'chmod-system'],
  ['chmod -R 777 ./uploads', 'ask', 'chmod-world-writable'],
  ['sudo chown -R www-data /etc', 'deny', 'chown-system'],
  ['chown -R deploy /var', 'deny', 'chown-system'],
  [':(){ :|:& };:', 'deny', 'fork-bomb'],
  // Processes
  ['kill -9 -1', 'deny', 'kill-all-processes'],
  ['kill -KILL -1', 'deny', 'kill-all-processes'],
  ['kill -- -1', 'deny', 'kill-all-processes'],
  ['killall node', 'deny', 'kill-by-common-name'],
  ['killall -9 node', 'deny', 'kill-by-common-name'],
  ['pkill node', 'deny', 'kill-by-common-name'],
  ['pkill -f node', 'deny', 'kill-by-common-name'],
  ['sudo pkill -9 -f node', 'deny', 'kill-by-common-name'],
  ['pkill -f "node server.js"', 'ask', 'pkill'],
  ['killall myworker', 'ask', 'killall'],
  ['fuser -k 3000/tcp', 'deny', 'fuser-kill'],
  ['sudo fuser -k -n tcp 3000', 'deny', 'fuser-kill'],
  ['fuser -km /mnt/data', 'deny', 'fuser-kill'],
  ['kill $(lsof -t -i:3000)', 'deny', 'kill-port-owner'],
  ['kill -9 $(lsof -ti :3000)', 'deny', 'kill-port-owner'],
  ['kill -9 `lsof -t -i tcp:8080`', 'deny', 'kill-port-owner'],
  ['lsof -ti:3000 | xargs kill -9', 'deny', 'kill-port-owner'],
  ["ps aux | grep node | awk '{print $2}' | xargs kill -9", 'deny', 'kill-by-common-name'],
  ['kill $(pgrep node)', 'deny', 'kill-by-common-name'],
  ['kill $(cat /var/run/app.pid)', 'ask', 'kill-unidentified'],
  ['npx kill-port 3000', 'deny', 'kill-port-owner'],
  // Services
  ['systemctl stop nginx', 'deny', 'stop-shared-service'],
  ['sudo systemctl restart nginx', 'deny', 'stop-shared-service'],
  ['sudo systemctl restart caddy', 'deny', 'stop-shared-service'],
  ['systemctl stop docker', 'deny', 'stop-shared-service'],
  ['systemctl restart postgresql@14-main', 'deny', 'stop-shared-service'],
  ['systemctl stop mysql', 'deny', 'stop-shared-service'],
  ['systemctl restart redis-server.service', 'deny', 'stop-shared-service'],
  ['systemctl stop pm2-ubuntu', 'deny', 'stop-shared-service'],
  ['systemctl disable --now apache2', 'deny', 'stop-shared-service'],
  ['service nginx restart', 'deny', 'stop-shared-service'],
  ['/etc/init.d/nginx stop', 'deny', 'stop-shared-service'],
  ['nginx -s stop', 'deny', 'stop-shared-service'],
  ['sudo systemctl restart myapp', 'ask', 'restart-service'],
  ['reboot', 'ask', 'reboot'],
  ['sudo shutdown -r now', 'ask', 'reboot'],
  ['systemctl reboot', 'ask', 'reboot'],
  ['init 6', 'ask', 'reboot'],
  // Firewalls
  ['iptables -F', 'deny', 'firewall-flush'],
  ['sudo iptables --flush', 'deny', 'firewall-flush'],
  ['iptables -P INPUT DROP', 'deny', 'firewall-default-drop'],
  ['ufw disable', 'deny', 'firewall-disable'],
  ['sudo ufw reset', 'deny', 'firewall-disable'],
  ['nft flush ruleset', 'deny', 'firewall-flush'],
  ['ufw enable', 'ask', 'firewall-enable'],
  // Docker
  ['docker system prune', 'deny', 'docker-system-prune'],
  ['docker system prune -af --volumes', 'deny', 'docker-system-prune'],
  ['docker volume prune -f', 'deny', 'docker-volume-prune'],
  ['docker rm -f $(docker ps -aq)', 'deny', 'docker-all-containers'],
  ['docker stop $(docker ps -q)', 'deny', 'docker-all-containers'],
  ['docker ps -aq | xargs docker rm -f', 'deny', 'docker-all-containers'],
  ['docker container rm -f $(docker container ls -aq)', 'deny', 'docker-all-containers'],
  ['docker rm -f web', 'ask', 'docker-rm'],
  ['docker stop web', 'ask', 'docker-stop'],
  ['docker volume rm pgdata', 'ask', 'docker-volume-rm'],
  ['docker image prune -a', 'ask', 'docker-prune'],
  ['docker compose down -v', 'ask', 'compose-down-volumes'],
  ['docker-compose down --volumes', 'ask', 'compose-down-volumes'],
  // Databases
  ['psql -c "DROP DATABASE prod"', 'deny', 'sql-drop'],
  ['psql "$DATABASE_URL" --command="drop table users;"', 'deny', 'sql-drop'],
  ["mysql -uroot -e 'DROP DATABASE shop'", 'deny', 'sql-drop'],
  ['echo "DROP TABLE users;" | psql', 'deny', 'sql-drop'],
  ['psql <<SQL\nDROP SCHEMA public CASCADE;\nSQL', 'deny', 'sql-drop'],
  ['psql -c "TRUNCATE orders"', 'ask', 'sql-truncate'],
  ['psql -c "DELETE FROM sessions"', 'ask', 'sql-delete-all'],
  ['psql -c "DELETE FROM sessions WHERE expires < now()"', 'allow'],
  ['dropdb shop', 'deny', 'sql-drop'],
  ["mongosh --eval 'db.dropDatabase()'", 'deny', 'sql-drop'],
  ['redis-cli FLUSHALL', 'deny', 'redis-flush'],
  ['npx prisma migrate reset --force', 'deny', 'prisma-migrate-reset'],
  ['npx prisma db push --force-reset', 'deny', 'prisma-force-reset'],
  ['npx prisma db push --accept-data-loss', 'ask', 'prisma-data-loss'],
  ['bin/rails db:drop', 'deny', 'rails-db-drop'],
  ['php artisan migrate:fresh', 'deny', 'artisan-db-wipe'],
  // Git
  ['git push --force origin main', 'deny', 'git-force-push-main'],
  ['git push -f origin master', 'deny', 'git-force-push-main'],
  ['git push origin +main', 'deny', 'git-force-push-main'],
  ['git push origin HEAD:main --force', 'deny', 'git-force-push-main'],
  ['git push --force', 'ask', 'git-force-push'],
  ['git push --force-with-lease origin main', 'ask', 'git-force-push-main-lease'],
  ['git push origin --delete main', 'deny', 'git-delete-main'],
  ['git reset --hard', 'ask', 'git-reset-hard'],
  ['git reset --hard origin/main', 'ask', 'git-reset-hard'],
  ['git clean -fdx', 'ask', 'git-clean'],
  ['git clean -fd', 'ask', 'git-clean'],
  ['git clean -ndx', 'allow'],
  ['git -C /srv/app push --force origin main', 'deny', 'git-force-push-main'],
  // Cloud
  ['terraform destroy', 'deny', 'terraform-destroy'],
  ['terraform destroy -auto-approve', 'deny', 'terraform-destroy'],
  ['tofu -chdir=infra destroy', 'deny', 'terraform-destroy'],
  ['terraform apply -destroy', 'deny', 'terraform-destroy'],
  ['terraform state rm aws_instance.web', 'ask', 'terraform-state-rm'],
  ['pulumi destroy --yes', 'deny', 'terraform-destroy'],
  ['kubectl delete ns production', 'deny', 'kubectl-delete-namespace'],
  ['kubectl delete namespace staging', 'deny', 'kubectl-delete-namespace'],
  ['kubectl delete pods --all -n prod', 'deny', 'kubectl-delete-all'],
  ['kubectl delete deploy web -n prod', 'ask', 'kubectl-delete'],
  ['kubectl delete -f k8s/', 'ask', 'kubectl-delete'],
  ['helm uninstall web', 'ask', 'helm-uninstall'],
  ['aws s3 rb s3://my-bucket --force', 'deny', 'aws-s3-rb-force'],
  ['aws ec2 terminate-instances --instance-ids i-0abc', 'deny', 'aws-terminate-instances'],
  ['aws rds delete-db-instance --db-instance-identifier prod', 'deny', 'aws-rds-delete'],
  ['aws s3 rm s3://bucket/data --recursive', 'ask', 'aws-s3-rm-recursive'],
  ['aws --region us-east-1 cloudformation delete-stack --stack-name web', 'ask', 'aws-delete'],
  ['gcloud projects delete my-project', 'deny', 'gcloud-project-delete'],
  // Publishing and the rest
  ['npm publish', 'ask', 'package-publish'],
  ['pnpm publish --access public', 'ask', 'package-publish'],
  ['crontab -r', 'deny', 'crontab-remove'],
];

const POWERSHELL: Row[] = [
  ['Stop-Process -Name node -Force', 'deny', 'kill-by-common-name'],
  ['Get-Process node | Stop-Process', 'deny', 'kill-by-common-name'],
  ['taskkill /F /IM node.exe', 'deny', 'kill-by-common-name'],
  ['taskkill /PID 4242', 'allow'],
  ['Remove-Item -Recurse -Force C:\\', 'deny', 'rm-rf-system'],
  ['rm -r -fo $env:USERPROFILE', 'deny', 'rm-rf-system'],
  ['Remove-Item -Recurse -Force .\\dist', 'ask', 'rm-rf'],
  ['Restart-Computer -Force', 'ask', 'reboot'],
  ['Stop-Service W3SVC', 'deny', 'stop-shared-service'],
  ['Write-Output "pm2 kill"', 'allow'],
  ['git commit -m "pm2 kill `"quoted`""', 'allow'],
  ['Get-ChildItem; pm2 kill', 'deny', 'pm2-kill'],
  ["Invoke-Command -ScriptBlock { pm2 kill }", 'deny', 'pm2-kill'],
  ["Invoke-Expression 'pm2 kill'", 'deny', 'pm2-kill'],
  ['Get-Process | Where-Object { $_.Name -eq "node" }', 'allow'],
  ['Format-Volume -DriveLetter D', 'deny', 'format-disk'],
  ['& "C:\\Program Files\\nodejs\\npx.cmd" pm2 kill', 'deny', 'pm2-kill'],
];

const UNREADABLE: Row[] = [
  // When the command cannot be read and mentions something dangerous, a person decides.
  ["pm2 kill 'unterminated", 'deny', 'pm2-kill'],
  ["echo 'unterminated pm2 kill", 'ask', 'unreadable'],
  ['echo "unterminated rm -rf /', 'ask', 'unreadable'],
  ['$(echo pm2) kill', 'ask', 'unreadable'],
  ['$CMD kill', 'ask', 'unreadable'],
  ['echo "unterminated, harmless', 'allow'],
];

const TABLE: Array<[string, Row[]]> = [
  ['shared-server commands', SHARED_BOX],
  ['pm2', PM2],
  ['wrappers and nesting', WRAPPERS],
  ['mentions that are not commands', MENTIONS],
  ['ordinary work', ORDINARY],
  ['destructive commands', DESTRUCTIVE],
  ['unreadable commands', UNREADABLE],
];

describe('classifyCommand — the table', () => {
  it('has at least 150 cases', () => {
    const total = TABLE.reduce((n, [, rows]) => n + rows.length, 0) + POWERSHELL.length;
    expect(total).toBeGreaterThanOrEqual(150);
  });

  for (const [group, rows] of TABLE) {
    describe(group, () => {
      for (const [command, verdict, rule] of rows) {
        it(`${verdict.padEnd(5)} ${JSON.stringify(command)}`, () => {
          const result = classifyCommand(command);
          expect(result.verdict, `${command} → ${result.rule}: ${result.reason}`).toBe(verdict);
          if (rule) expect(result.rule).toBe(rule);
        });
      }
    });
  }

  describe('PowerShell', () => {
    for (const [command, verdict, rule] of POWERSHELL) {
      it(`${verdict.padEnd(5)} ${JSON.stringify(command)}`, () => {
        const result = classifyCommand(command, { dialect: 'powershell' });
        expect(result.verdict, `${command} → ${result.rule}: ${result.reason}`).toBe(verdict);
        if (rule) expect(result.rule).toBe(rule);
      });
    }
  });
});

describe('classifyCommand — what it says', () => {
  it('offers the narrower command for the shared-server commands', () => {
    expect(classifyCommand('pm2 kill').saferAlternative).toBe('Restart only your app: pm2 restart <name>. Check first with pm2 describe <name>.');
    expect(classifyCommand('fuser -k 3000/tcp').saferAlternative).toContain("ss -ltnp 'sport = :3000'");
    expect(classifyCommand('kill $(lsof -t -i:8080)').saferAlternative).toContain("sport = :8080");
  });

  it('explains why pm2 save needs a person', () => {
    expect(classifyCommand('pm2 save').reason).toMatch(/stopped, errored or deleted right now stays that way after the next reboot/);
  });

  it('reports the worst thing in a chain, whatever order it comes in', () => {
    expect(classifyCommand('pm2 save && pm2 kill').verdict).toBe('deny');
    expect(classifyCommand('pm2 kill && pm2 save').verdict).toBe('deny');
    expect(classifyCommand('git reset --hard; ls').verdict).toBe('ask');
  });

  it('does not echo the command back in its reason', () => {
    // A command can carry a password in a URL. The reason names the rule, not the line.
    const secretish = 'psql postgres://admin:' + 'hunter' + '2@db/prod -c "DROP DATABASE prod"';
    const result = classifyCommand(secretish);
    expect(result.verdict).toBe('deny');
    expect(result.reason).not.toContain('hunter');
  });
});

describe('classifyCommand — hostile input', () => {
  it('answers quickly on long and deeply nested input instead of hanging the agent', () => {
    const nested = '$('.repeat(200) + 'pm2 kill' + ')'.repeat(200);
    const started = performance.now();
    const deep = classifyCommand(nested);
    expect(deep.verdict).not.toBe('allow');

    const long = 'echo ' + 'a'.repeat(500_000) + ' && pm2 kill';
    const result = classifyCommand(long);
    // Past the read limit the tail is unread — and it mentions pm2, so a person looks.
    expect(result.verdict).toBe('ask');
    expect(performance.now() - started).toBeLessThan(2000);
  });

  it('stays linear on the shapes that were not: a 25,000-stage pipe and 100 KB of ALTER TABLE', () => {
    // 1.3 s and 212 ms before the fixes in classify.ts (UPSTREAM_MAX, the split ALTER test).
    for (const command of ['a | '.repeat(25_000) + 'xargs kill', 'psql -c "' + 'alter table x '.repeat(7000) + '"']) {
      const started = performance.now();
      classifyCommand(command);
      expect(performance.now() - started).toBeLessThan(400);
    }
    // Still sees the pid source when it is among the stages right before the kill.
    expect(classifyCommand('ls | '.repeat(100) + 'lsof -ti:3000 | xargs kill').rule).toBe('kill-port-owner');
  });

  it('caps nesting through bash -c as well', () => {
    let command = 'pm2 kill';
    for (let i = 0; i < 20; i += 1) command = `bash -c ${JSON.stringify(command)}`;
    expect(classifyCommand(command).verdict).not.toBe('allow');
  });

  it('never throws on arbitrary bytes', () => {
    const samples = ['"', "'", '`', '$(', '${', '<<', '<<<', '\\', ')', '(((', '|||', '&&&', ';;;', String.fromCharCode(0), '\n\n'];
    for (const a of samples) for (const b of samples) {
      expect(() => classifyCommand(a + 'pm2 kill' + b)).not.toThrow();
    }
  });
});

describe('isSystemPath', () => {
  it.each(['/', '/*', '//', '/etc', '/etc/', '/var/*', '~', '~/', '$HOME', '/tmp/..', 'C:\\', 'c:/Windows', 'D:'])('%s is a system path', (p) => {
    expect(isSystemPath(p)).toBe(true);
  });
  it.each(['/srv/app', '/home/deploy/app', './dist', '.', 'node_modules', '/tmp/build', '/var/www/site/cache'])('%s is not', (p) => {
    expect(isSystemPath(p)).toBe(false);
  });
});

describe('the shell parser', () => {
  it('keeps quoted text as one argument and drops comments', () => {
    const script = parse('git commit -m "a; pm2 kill" # pm2 kill');
    expect(script.pipelines).toHaveLength(1);
    expect(script.pipelines[0]!.stages[0]!.words.map((w) => w.text)).toEqual(['git', 'commit', '-m', 'a; pm2 kill']);
  });

  it('splits pipelines and separators', () => {
    const script = parse('a | b && c; d || e & f');
    expect(script.pipelines.map((p) => p.stages.map((s) => s.words[0]!.text))).toEqual([['a', 'b'], ['c'], ['d'], ['e'], ['f']]);
  });

  it('reads here-document bodies', () => {
    const script = parse("cat <<'EOF'\nline one\nEOF\nls");
    expect(script.pipelines[0]!.stages[0]!.heredoc).toBe('line one');
    expect(script.pipelines[1]!.stages[0]!.words[0]!.text).toBe('ls');
  });

  it('separates redirections from arguments', () => {
    const stage = parse('node app.js > out.log 2>&1').pipelines[0]!.stages[0]!;
    expect(stage.words.map((w) => w.text)).toEqual(['node', 'app.js']);
    expect(stage.redirects.map((r) => [r.op, r.target?.text])).toEqual([['>', 'out.log'], ['>&', '1']]);
  });
});
