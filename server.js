#!/usr/bin/env node
'use strict';

const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn, execFile } = require('child_process');
const { randomUUID, randomBytes } = require('crypto');

const PORT = 65432;
const PEM = path.join(os.homedir(), 'server.pem');
const RULES_FILE = path.join(__dirname, 'rules.json');
const SOCAT = 'socat';
const TOKEN = randomBytes(24).toString('base64url');

// ---------- rules persistence ----------

function loadRules() {
  try {
    return JSON.parse(fs.readFileSync(RULES_FILE, 'utf8'));
  } catch {
    return [];
  }
}

function saveRules(rules) {
  fs.writeFileSync(RULES_FILE, JSON.stringify(rules, null, 2));
}

// ---------- validation ----------

function validateRule(body) {
  const errors = [];
  const localPort = Number(body.localPort);
  const targetPort = Number(body.targetPort);
  const targetHost = String(body.targetHost || '').trim();
  const whitelist = String(body.whitelist || '').trim();
  const name = String(body.name || '').trim().slice(0, 64);
  const proto = body.proto === 'tcp' ? 'tcp' : 'openssl';

  if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) errors.push('本地端口无效');
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) errors.push('转发端口无效');
  if (!/^[a-zA-Z0-9._-]+$/.test(targetHost) || targetHost.length > 253) errors.push('目标主机无效');
  if (whitelist && !/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(whitelist)) errors.push('白名单须为 CIDR，如 192.168.1.0/24');
  if (whitelist) {
    const [ip, bits] = whitelist.split('/');
    const octetsOk = ip.split('.').every(o => Number(o) <= 255);
    if (!octetsOk || Number(bits) > 32) errors.push('白名单 CIDR 不合法');
  }
  if (errors.length) return { errors };
  return {
    rule: {
      id: body.id || randomUUID(),
      name,
      proto,
      localPort,
      targetHost,
      targetPort,
      lan: !!body.lan,
      whitelist,
    },
  };
}

function buildSocatArgs(rule) {
  let listen;
  if (rule.proto === 'openssl') {
    listen = `OPENSSL-LISTEN:${rule.localPort},fork,reuseaddr,cert=${PEM},verify=0`;
  } else {
    listen = `TCP-LISTEN:${rule.localPort},fork,reuseaddr`;
  }
  if (!rule.lan) listen += ',bind=127.0.0.1';
  if (rule.whitelist) listen += `,range=${rule.whitelist}`;
  return [listen, `TCP:${rule.targetHost}:${rule.targetPort}`];
}

// ---------- process discovery ----------

function listSocatProcesses() {
  return new Promise(resolve => {
    execFile('ps', ['-axo', 'pid=,ppid=,command='], { maxBuffer: 1024 * 1024 }, (err, stdout) => {
      if (err) return resolve([]);
      const procs = [];
      const pids = new Set();
      for (const line of stdout.split('\n')) {
        const m = line.match(/^\s*(\d+)\s+(\d+)\s+(.*)$/);
        if (!m) continue;
        const [, pid, ppid, cmd] = m;
        // match socat invocations: "socat <addr>-LISTEN:..." (argv[0] ends with socat)
        if (!/(^|\/)socat\s/i.test(cmd)) continue;
        if (!/(?:TCP[46]?|OPENSSL|SSL)-LISTEN:/i.test(cmd)) continue;
        pids.add(Number(pid));
        procs.push({ pid: Number(pid), ppid: Number(ppid), cmd });
      }
      // drop fork children (their ppid is another socat listener)
      const parents = procs.filter(p => !pids.has(p.ppid));
      resolve(parents.map(parseSocatCmd));
    });
  });
}

function parseSocatCmd(p) {
  const cmd = p.cmd;
  const listenMatch = cmd.match(/(TCP[46]?|OPENSSL|SSL)-LISTEN:(\d+)((?:,[^\s]+)?)/i);
  const targetMatch = cmd.match(/\s(?:TCP[46]?|OPENSSL|SSL):([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\]):(\d+)/i);
  const opts = listenMatch ? listenMatch[3] : '';
  const bindMatch = opts.match(/bind=([^\s,]+)/i);
  const rangeMatch = opts.match(/range=([^\s,]+)/i);
  const bound = bindMatch ? bindMatch[1] : null;
  const proto = listenMatch && /^openssl|^ssl/i.test(listenMatch[1]) ? 'openssl' : 'tcp';
  return {
    pid: p.pid,
    proto,
    localPort: listenMatch ? Number(listenMatch[2]) : null,
    lan: !(bound === '127.0.0.1' || bound === 'localhost' || bound === '::1'),
    whitelist: rangeMatch ? rangeMatch[1] : '',
    targetHost: targetMatch ? targetMatch[1].replace(/^\[|\]$/g, '') : '',
    targetPort: targetMatch ? Number(targetMatch[2]) : null,
    cmd,
  };
}

function procMatchesRule(proc, rule) {
  return (
    proc.proto === (rule.proto || 'tcp') &&
    proc.localPort === rule.localPort &&
    proc.targetHost === rule.targetHost &&
    proc.targetPort === rule.targetPort &&
    proc.lan === !!rule.lan &&
    proc.whitelist === (rule.whitelist || '')
  );
}

// ---------- start / stop ----------

function startRule(rule) {
  return new Promise((resolve, reject) => {
    const child = spawn(SOCAT, buildSocatArgs(rule), {
      detached: true,
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let stderr = '';
    child.stderr.on('data', d => { stderr += d; });
    let settled = false;
    const fail = msg => {
      if (settled) return;
      settled = true;
      reject(new Error(msg));
    };
    child.on('error', e => fail(`socat 启动失败：${e.message}`));
    child.on('exit', code => fail(`socat 启动失败：${stderr.trim() || '退出码 ' + code}`));
    child.on('spawn', () => {
      // socat 若参数/端口有问题会在数百毫秒内退出；存活 800ms 视为成功
      setTimeout(() => {
        if (settled) return;
        settled = true;
        child.stderr.destroy();
        child.unref();
        resolve(child.pid);
      }, 800);
    });
  });
}

function killTree(pid) {
  return new Promise(resolve => {
    execFile('ps', ['-axo', 'pid=,ppid='], (err, stdout) => {
      const children = [];
      if (!err) {
        for (const line of stdout.split('\n')) {
          const m = line.match(/^\s*(\d+)\s+(\d+)\s*$/);
          if (m && Number(m[2]) === pid) children.push(Number(m[1]));
        }
      }
      for (const c of children) {
        try { process.kill(c, 'SIGTERM'); } catch {}
      }
      try { process.kill(pid, 'SIGTERM'); } catch {}
      resolve();
    });
  });
}

// ---------- HTTP ----------

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => {
      data += c;
      if (data.length > 64 * 1024) req.destroy();
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}

async function getStatus() {
  const rules = loadRules();
  const procs = await listSocatProcesses();
  const managedPids = new Set();
  const ruleViews = rules.map(r => {
    const proc = procs.find(p => procMatchesRule(p, r));
    if (proc) managedPids.add(proc.pid);
    return { ...r, running: !!proc, pid: proc ? proc.pid : null };
  });
  const unmanaged = procs.filter(p => !managedPids.has(p.pid));
  return { rules: ruleViews, unmanaged };
}

const server = https.createServer(
  {
    key: fs.readFileSync(PEM),
    cert: fs.readFileSync(PEM),
  },
  async (req, res) => {
    const url = new URL(req.url, 'https://x');
    if (url.searchParams.get('token') !== TOKEN) {
      json(res, 401, { errors: ['token 无效或缺失，请使用控制台打印的完整 URL 访问'] });
      return;
    }
    const route = `${req.method} ${url.pathname}`;
    try {
      if (route === 'GET /') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(INDEX_HTML);
        return;
      }
      if (route === 'GET /api/status') {
        json(res, 200, await getStatus());
        return;
      }
      if (route === 'POST /api/rules') {
        const body = await readBody(req);
        const { rule, errors } = validateRule(body);
        if (errors) return json(res, 400, { errors });
        const rules = loadRules();
        if (rules.some(r => r.localPort === rule.localPort)) {
          return json(res, 400, { errors: [`本地端口 ${rule.localPort} 已有规则`] });
        }
        rules.push(rule);
        saveRules(rules);
        json(res, 200, { rule });
        return;
      }
      const ruleAction = url.pathname.match(/^\/api\/rules\/([\w-]+)\/(start|stop)$/);
      if (ruleAction && req.method === 'POST') {
        const [, id, action] = ruleAction;
        const rules = loadRules();
        const rule = rules.find(r => r.id === id);
        if (!rule) return json(res, 404, { errors: ['规则不存在'] });
        if (action === 'start') {
          const procs = await listSocatProcesses();
          if (procs.some(p => procMatchesRule(p, rule))) return json(res, 400, { errors: ['已在运行'] });
          if (procs.some(p => p.localPort === rule.localPort)) {
            return json(res, 400, { errors: [`本地端口 ${rule.localPort} 被其他转发占用`] });
          }
          const pid = await startRule(rule);
          json(res, 200, { pid });
        } else {
          const procs = await listSocatProcesses();
          const proc = procs.find(p => procMatchesRule(p, rule));
          if (!proc) return json(res, 400, { errors: ['未在运行'] });
          await killTree(proc.pid);
          json(res, 200, { ok: true });
        }
        return;
      }
      const ruleDelete = url.pathname.match(/^\/api\/rules\/([\w-]+)$/);
      if (ruleDelete && req.method === 'DELETE') {
        const id = ruleDelete[1];
        const rules = loadRules();
        const next = rules.filter(r => r.id !== id);
        if (next.length === rules.length) return json(res, 404, { errors: ['规则不存在'] });
        saveRules(next);
        json(res, 200, { ok: true });
        return;
      }
      if (route === 'POST /api/kill') {
        const body = await readBody(req);
        const pid = Number(body.pid);
        if (!Number.isInteger(pid) || pid <= 0) return json(res, 400, { errors: ['pid 无效'] });
        const procs = await listSocatProcesses();
        if (!procs.some(p => p.pid === pid)) return json(res, 400, { errors: ['不是 socat 监听进程'] });
        await killTree(pid);
        json(res, 200, { ok: true });
        return;
      }
      json(res, 404, { errors: ['not found'] });
    } catch (e) {
      json(res, 500, { errors: [String(e.message || e)] });
    }
  }
);

server.listen(PORT, () => {
  console.log(`socat GUI 已启动，访问地址：`);
  console.log(`  https://127.0.0.1:${PORT}/?token=${TOKEN}`);
  console.log(`  https://<本机IP>:${PORT}/?token=${TOKEN}`);
});

// ---------- frontend ----------

const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
