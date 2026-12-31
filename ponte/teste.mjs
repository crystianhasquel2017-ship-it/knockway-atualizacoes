// Testes da ponte: sobe o wrangler local e conversa com ela como os aparelhos fazem.
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const PORTA = 18787, HOST = `127.0.0.1:${PORTA}`, pasta = mkdtempSync(join(tmpdir(), 'ponte-'));
const dev = spawn(process.execPath, ['node_modules/wrangler/bin/wrangler.js', 'dev', '--port', PORTA, '--ip', '127.0.0.1', '--persist-to', pasta, '--show-interactive-dev-session=false'],
  { env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1', NO_PROXY: '127.0.0.1' }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
let saida = ''; dev.stdout.on('data', d => saida += d); dev.stderr.on('data', d => saida += d);
const espera = ms => new Promise(r => setTimeout(r, ms));
const abertos = new Set();

let casa = 0;
const novoIP = () => `198.51.100.${++casa}`;
function abre(acao, endereco, ip, mais = {}) {
  const ws = new WebSocket(`ws://${HOST}/v1/${acao}`, { headers: { 'X-Knockway-Endereco': endereco, 'CF-Connecting-IP': ip, ...mais } });
  ws.binaryType = 'arraybuffer'; abertos.add(ws);
  const fila = [], quem = [];
  const poe = x => quem.length ? quem.shift()(x) : fila.push(x);
  ws.onmessage = e => poe(typeof e.data === 'string' ? JSON.parse(e.data) : Buffer.from(e.data));
  ws.onclose = e => { clearInterval(olho); abertos.delete(ws); if (vezes < 4) poe({ op: 'fechou', codigo: e.code, motivo: e.reason }); };
  // O cliente do Node só avisa o fim quando o TCP também fecha, e o wrangler local demora nisso.
  let vezes = 0;
  const olho = setInterval(() => { if (ws.readyState === 2 && ++vezes === 4) poe({ op: 'fechou', codigo: 0 }); }, 500);
  ws.onerror = () => {};
  ws.proxima = () => fila.length ? Promise.resolve(fila.shift()) : Promise.race([new Promise(r => quem.push(r)), espera(15000).then(() => { throw Error('nada chegou em ' + acao); })]);
  return ws;
}
function aparelho(id) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { id, chave: publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'), privateKey };
}
async function espere(ap, endereco, ip, { host = HOST, id = ap.id } = {}) {
  const ws = abre('esperar', endereco, ip), d = await ws.proxima();
  if (d.op !== 'desafio') return [ws, d];
  ws.send(JSON.stringify({ op: 'registrar', chave: ap.chave, id, assinatura: sign(null, Buffer.from(`knockway-ponte-v1\n${host}\n${d.nonce}\n${endereco}\n${id}`), ap.privateKey).toString('base64') }));
  return [ws, await ws.proxima()];
}
async function liga(dono, endereco, ip, mais) {
  const c = abre('ligar', endereco, ip, mais), ch = await dono.proxima();
  assert.equal(ch.op, 'chegou');
  const a = abre('atender', endereco, '192.0.2.1', { 'X-Knockway-Token': ch.token });
  assert.equal((await a.proxima()).op, 'pronto');
  const p = await c.proxima(); assert.equal(p.op, 'pronto');
  return { c, a, ch, p };
}
const recusou = async ws => { const m = await ws.proxima(); assert.equal(m.op, 'fechou'); return m; };
const status = async (acao, endereco, ip, mais = {}) => {
  // O fetch não faz a troca de protocolo; usa um pedido cru para ver o motivo.
  const { request } = await import('node:http');
  return new Promise((ok, no) => {
    const r = request({ host: '127.0.0.1', port: PORTA, path: '/v1/' + acao, headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'AAAAAAAAAAAAAAAAAAAAAA==', 'X-Knockway-Endereco': endereco, 'CF-Connecting-IP': ip, ...mais } });
    r.on('upgrade', (x, s) => { s.destroy(); ok('101'); }); r.on('response', async x => { let t = ''; for await (const d of x) t += d; ok(x.statusCode + ' ' + t); }); r.on('error', no); r.end();
  });
};

const testes = {
  async 'repassa nos dois sentidos'() {
    const A = aparelho('111111111111'), [dono, r] = await espere(A, '10000001', novoIP());
    assert.equal(r.op, 'ok');
    const { c, a, p } = await liga(dono, '10000001', novoIP());
    assert.equal(p.resta, 0);
    const grande = Buffer.alloc(200 << 10, 7);
    c.send(Buffer.from('oi')); assert.equal((await a.proxima()).toString(), 'oi');
    a.send(grande); assert.equal(createHash('sha1').update(await c.proxima()).digest('hex'), createHash('sha1').update(grande).digest('hex'));
    c.close(); assert.equal((await a.proxima()).op, 'fechou');
    const de = await liga(dono, '10000001', novoIP()); // o registro continua de pé
    de.a.close(); assert.equal((await de.c.proxima()).op, 'fechou');
  },
  async 'exige a chave'() {
    const A = aparelho('222222222222'), B = aparelho('222222222222');
    for (const [ap, o] of [[{ ...A, chave: B.chave }, {}], [A, { host: 'ponte.falsa.example' }], [A, { id: '22' }]])
      assert.equal((await espere(ap, '10000002', novoIP(), o))[1].codigo, 4003);
    assert.match(await status('ligar', '10000002', novoIP()), /^404 fora/);
    const ws = abre('esperar', '10000002', novoIP()); await ws.proxima(); ws.send('lixo');
    assert.equal((await recusou(ws)).codigo, 4000);
  },
  async 'voltar substitui o registro antigo'() {
    const A = aparelho('333333333333'), [velho] = await espere(A, '10000003', novoIP()), [novo] = await espere(A, '10000003', novoIP());
    assert.equal((await recusou(velho)).codigo, 4001);
    await liga(novo, '10000003', novoIP());
  },
  async 'impostor não tira o lugar do dono'() {
    const A = aparelho('444444444444'), casa = novoIP();
    let [dono] = await espere(A, '10000004', casa); dono.close(); await espera(300);
    // O dono está fora do ar e o lugar fica cheio de impostores.
    const falsos = [];
    for (let i = 0; i < 10; i++) falsos.push(await espere(aparelho('444444444444'), '10000004', novoIP()));
    assert.equal(falsos.filter(f => f[1].op === 'ok').length, 8);
    const ip = novoIP(), da = []; // da mesma rede, só alguns
    for (let i = 0; i < 5; i++) da.push((await espere(aparelho('9'.repeat(12)), '10000014', ip))[1].op);
    assert.equal(da.filter(x => x === 'ok').length, 3);
    let r; [dono, r] = await espere(A, '10000004', casa);
    assert.equal(r.op, 'ok');
    const { p } = await liga(dono, '10000004', novoIP()); // e é o primeiro da fila
    assert.equal(p.resta, 7);
    // Sem o dono, quem liga percorre os outros.
    const c = abre('ligar', '10000004', novoIP(), { 'X-Knockway-Vez': '1' }), seg = await Promise.race(falsos.filter(f => f[1].op === 'ok').map(f => f[0].proxima().then(m => m.op === 'chegou' ? m : new Promise(() => {}))));
    assert.equal(seg.op, 'chegou'); c.close();
    assert.match(await status('ligar', '10000004', novoIP(), { 'X-Knockway-Vez': '8' }), /^404/);
  },
  async 'recusa e silêncio'() {
    const A = aparelho('555555555555'), [dono] = await espere(A, '10000005', novoIP()), ip = novoIP();
    let c = abre('ligar', '10000005', ip), ch = await dono.proxima();
    const outro = abre('ligar', '10000005', ip), ch2 = await dono.proxima();
    assert.equal(ch.origem, ch2.origem); assert.ok(!JSON.stringify(ch).includes(ip));
    assert.match(await status('ligar', '10000005', ip), /^429 ocupado/);
    dono.send(JSON.stringify({ op: 'recusa', token: ch.token }));
    assert.deepEqual(await c.proxima(), { op: 'erro', motivo: 'recusa', resta: 0 });
    assert.equal((await outro.proxima()).motivo, 'mudo'); // ninguém atendeu em 10 s
    assert.equal((await recusou(dono)).codigo, 4002);
    assert.match(await status('atender', '10000005', ip, { 'X-Knockway-Token': ch2.token }), /^404/);
  },
  async 'limites de tamanho, texto e ritmo'() {
    const A = aparelho('666666666666'), [dono] = await espere(A, '10000006', novoIP());
    for (const f of [c => c.send(Buffer.alloc((256 << 10) + 1)), c => c.send('texto'), c => { for (let i = 0; i < 1600; i++) c.send(Buffer.from([1])); }]) {
      const { c, a } = await liga(dono, '10000006', novoIP()); f(c);
      for (;;) { const m = await a.proxima(); if (m.op === 'fechou') break; }
    }
  },
  async 'varredura é barrada'() {
    const ip = novoIP(); let n = 0;
    for (; n < 40; n++) if ((await status('ligar', String(20000000 + n), ip)).startsWith('429')) break;
    assert.equal(n, 15);
    const A = aparelho('777777777777'); await espere(A, '10000007', novoIP());
    assert.match(await status('ligar', '10000007', ip), /^429/); // nem um endereço que existe
    assert.equal(await status('ligar', '10000007', novoIP()), '101');
    const casa6 = '2001:db8:1:2'; // trocar o fim do IPv6 não ajuda
    for (n = 0; n < 40; n++) if ((await status('ligar', String(30000000 + n), `${casa6}${n.toString(16).padStart(2, '0')}::${n + 1}`.replace('1:2', '1:12'))).startsWith('429')) break;
    assert.equal(n, 15);
  },
  async 'programas mais novos'() {
    const x = await fetch(`http://${HOST}/v2/ligar`); assert.equal(x.status, 404); assert.equal(await x.text(), 'versao');
    const A = aparelho('888888888888'), ws = abre('esperar', '10000008', novoIP(), { 'X-Knockway-Futuro': 'x' }), d = await ws.proxima();
    assert.equal(d.versao, 1);
    ws.send(JSON.stringify({ op: 'registrar', novidade: { a: 1 }, chave: A.chave, id: A.id, assinatura: sign(null, Buffer.from(`knockway-ponte-v1\n${HOST}\n${d.nonce}\n10000008\n${A.id}`), A.privateKey).toString('base64') }));
    assert.equal((await ws.proxima()).op, 'ok');
    ws.send(JSON.stringify({ op: 'ordem-do-futuro' }));
    await liga(ws, '10000008', novoIP());
  },
  async 'pedidos estranhos'() {
    for (const e of ['', '1234', 'abcdefgh', '123456789']) assert.match(await status('ligar', e, novoIP()), /^400/);
    assert.match(await status('outra', '10000001', novoIP()), /^404/);
    const p = await fetch(`http://${HOST}/`);
    assert.equal(p.status, 200); assert.equal(p.headers.get('x-knockway-ponte'), '1');
    assert.match(await p.text(), /A ponte do Knockway está funcionando/);
    assert.equal((await fetch(`http://${HOST}/v1/ligar`)).status, 426);
  },
};

let ruins = 0;
try {
  for (let i = 0; ; i++) { try { await fetch(`http://${HOST}/`); break; } catch { if (i > 120) throw Error('a ponte não subiu:\n' + saida); await espera(500); } }
  for (const [nome, f] of Object.entries(testes)) {
    try { await f(); console.log('ok   ', nome); } catch (e) { ruins++; console.log('FALHA', nome, e); }
    for (const w of abertos) w.close();
  }
  assert.ok(!/198\.51\.100|1000000\d/.test(saida), 'a ponte escreveu IP ou endereço no registro');
} finally {
  try { process.kill(-dev.pid, 'SIGTERM'); } catch { console.log('a ponte local caiu sozinha:\n' + saida.slice(-3000)); ruins++; } await espera(500);
  try { rmSync(pasta, { recursive: true, force: true }); } catch {}
}
process.exit(ruins ? 1 : 0);
