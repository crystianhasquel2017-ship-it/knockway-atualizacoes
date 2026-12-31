// Ponte do Knockway: junta dois aparelhos que não estão na mesma rede.
//
// Ela só repassa bytes que já saem cifrados de um aparelho e só são abertos no
// outro (TLS 1.3 com a chave de cada um). Não grava IP, endereço nem conteúdo.
//
// Há um objeto por endereço de 8 números. Quem espera pedidos deixa um WebSocket
// aberto nele, adormecido, sem gastar a cota. Quem liga entra no mesmo objeto, que
// repassa os quadros entre os dois. Um segundo tipo de objeto conta as tentativas de
// cada origem, para ninguém varrer endereços.

//
// Protocolo 1 (caminhos /v1/...). A ponte publicada não se atualiza sozinha, então:
// - programas novos podem mandar campos, cabeçalhos e ordens a mais: ela ignora;
// - uma mudança incompatível ganha /v2, sem retirar /v1; quem recebe "versao" sabe
//   que a ponte é antiga e volta a falar a versão que ela diz conhecer.

import { DurableObject } from 'cloudflare:workers';

const VERSAO = 1;
const PAGINA = `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Ponte do Knockway</title>
<body style="font:18px system-ui;margin:15vh auto;max-width:32em;padding:0 1em"><h1 style="font-size:1.5em">A ponte do Knockway está funcionando</h1>
<p>Ela junta aparelhos que não estão na mesma rede. O conteúdo passa por aqui já cifrado: a ponte não vê nem guarda telas, arquivos ou senhas.</p><p><small>Protocolo ${VERSAO}</small></p>`;

const MIN = 60_000, DIA = 24 * 60 * MIN;
const LIMITES = {
  esperar: { vezes: 120, tempo: 10 * MIN },
  ligar: { vezes: 40, tempo: 10 * MIN },
  falha: { vezes: 15, tempo: 10 * MIN }, // endereços que não atendem
  falhaDia: { vezes: 80, tempo: DIA },
};
const CANDIDATOS = 8;         // aparelhos esperando no mesmo endereço de 8 números
const POR_ORIGEM = 3;         // deles, quantos da mesma rede
const PARES = 8;              // conexões ao mesmo tempo em um endereço
const ESPERAS_POR_ORIGEM = 2; // tentativas simultâneas da mesma rede
const QUADRO = 256 << 10;     // maior mensagem
const RITMO = 1500;           // mensagens por conexão a cada 10 s
const GUARDADOS = 32, ESQUECE = 180 * DIA;

const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sorteio = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const bytes = s => new TextEncoder().encode(s);
const nega = (status, motivo) => new Response(motivo, { status });
const de64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

// Um IPv6 vale pela rede (/56): cada casa recebe milhares de endereços.
export function rede(ip) {
  if (!ip.includes(':')) return ip;
  const [a, b = ''] = ip.toLowerCase().split('::'), x = a.split(':').filter(Boolean), y = b.split(':').filter(Boolean);
  if (y.at(-1)?.includes('.') && !x.length) return y.at(-1); // IPv4 dentro de IPv6
  const g = [...x, ...Array(Math.max(0, 8 - x.length - y.length)).fill('0'), ...y].slice(0, 4).map(s => s.padStart(4, '0'));
  return g.join('').slice(0, 14);
}

export default {
  async fetch(req, env) {
    const r = await this.atende(req, env);
    if (r.status !== 101) r.headers.set('X-Knockway-Ponte', String(VERSAO));
    return r;
  },
  async atende(req, env) {
    const url = new URL(req.url), acao = { '/v1/esperar': 'esperar', '/v1/ligar': 'ligar', '/v1/atender': 'atender' }[url.pathname];
    if (url.pathname === '/') return new Response(PAGINA, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" } });
    if (!acao) return /^\/v\d+\//.test(url.pathname) ? nega(404, 'versao') : nega(404, 'caminho');
    if (req.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return nega(426, 'websocket');
    // O endereço vai no cabeçalho, e não no caminho, que costuma parar em registros.
    const endereco = req.headers.get('X-Knockway-Endereco') || '';
    if (!/^\d{8}$/.test(endereco)) return nega(400, 'endereco');
    const ip = rede(req.headers.get('CF-Connecting-IP') || 'desconhecido');
    const porteiro = env.PORTEIRO.getByName(hex(await crypto.subtle.digest('SHA-256', bytes('porteiro ' + ip))));
    if (acao !== 'atender' && !await porteiro.permitir(acao)) return nega(429, 'tentativas');
    const h = new Headers(req.headers);
    h.set('X-Knockway-Origem', ip);
    const r = await env.ENDERECO.getByName(endereco).fetch(new Request(req, { headers: h }));
    if (acao === 'ligar' && r.status === 404 && !+req.headers.get('X-Knockway-Vez')) await porteiro.falhou();
    return new Response(r.body, r);
  },
};

/** Conta tentativas por origem. O nome do objeto é um resumo, não o IP. */
export class Porteiro extends DurableObject {
  async conta(nomes) {
    const c = await this.ctx.storage.get('c') || {}, agora = Date.now();
    let bom = true;
    for (const n of nomes) {
      const l = LIMITES[n], v = c[n] && agora - c[n].t < l.tempo ? c[n] : { n: 0, t: agora };
      v.n = Math.min(v.n + 1, l.vezes + 1); c[n] = v;
      if (v.n > l.vezes) bom = false;
    }
    await this.ctx.storage.put('c', c);
    if (await this.ctx.storage.getAlarm() == null) await this.ctx.storage.setAlarm(agora + DIA);
    return bom;
  }
  async permitir(acao) {
    const c = await this.ctx.storage.get('c') || {}, agora = Date.now();
    if (acao === 'ligar') for (const n of ['falha', 'falhaDia']) if (c[n] && c[n].n >= LIMITES[n].vezes && agora - c[n].t < LIMITES[n].tempo) return false;
    if (c[acao] && c[acao].n > LIMITES[acao].vezes && agora - c[acao].t < LIMITES[acao].tempo) return false; // já barrado: nem grava
    return this.conta([acao]);
  }
  async falhou() { await this.conta(['falha', 'falhaDia']); }
  async alarm() { await this.ctx.storage.deleteAll(); }
}

/** Um endereço de 8 números: quem espera nele e as conexões em andamento. */
export class Endereco extends DurableObject {
  pares = new Map();
  ritmo = new Map();

  async fetch(req) {
    const h = n => req.headers.get('X-Knockway-' + n) || '';
    const origem = await this.apelido(h('Origem')), acao = new URL(req.url).pathname.slice(4);
    if (acao === 'esperar') return this.esperar(new URL(req.url).host, h('Endereco'), origem);
    if (acao === 'ligar') return this.ligar(origem, h('Id'), Math.max(0, +h('Vez') || 0));
    return this.atender(h('Token'));
  }

  // O apelido deixa quem é acessado limitar pedidos seguidos da mesma rede sem
  // saber o IP. Muda de um endereço para outro, então não serve para seguir ninguém.
  async apelido(ip) {
    let sal = this.sal ??= await this.ctx.storage.get('sal');
    if (!sal) { sal = this.sal = sorteio(16); await this.ctx.storage.put('sal', sal); }
    return hex(await crypto.subtle.digest('SHA-256', bytes(sal + ' ' + ip))).slice(0, 16);
  }

  aceita(tags, dados) {
    const { 0: fora, 1: ws } = new WebSocketPair();
    this.ctx.acceptWebSocket(ws, tags);
    ws.serializeAttachment(dados);
    return [ws, new Response(null, { status: 101, webSocket: fora })];
  }

  esperando() {
    return this.ctx.getWebSockets('h').map(ws => ({ ws, d: ws.deserializeAttachment() })).filter(x => x.d.t === 'h' && x.ws.readyState === 1)
      .sort((a, b) => a.d.desde - b.d.desde);
  }

  esperar(host, endereco, origem) {
    const novos = this.ctx.getWebSockets('h').filter(w => w.deserializeAttachment().t === 'novo');
    if (novos.length >= 12) return nega(429, 'tentativas');
    const nonce = sorteio(24), [ws, r] = this.aceita(['h'], { t: 'novo', nonce, host, endereco, origem });
    ws.send(JSON.stringify({ op: 'desafio', versao: VERSAO, nonce }));
    setTimeout(() => { try { if (ws.deserializeAttachment().t === 'novo') ws.close(4000, 'demorou'); } catch {} }, 10_000);
    return r;
  }

  // Quem espera prova que tem a chave. O endereço curto é só declarado: conferi-lo
  // exige um cálculo pesado de propósito (scrypt), que não cabe aqui. Quem liga faz
  // essa conferência pela chave do outro lado e, se não bater, tenta o seguinte.
  // Por isso vale a antiguidade: quem chega depois nunca tira o lugar de quem já usa.
  async registrar(ws, d, m) {
    const chave = String(m.chave), id = String(m.id);
    let bom = false;
    try {
      const k = await crypto.subtle.importKey('raw', de64(chave), 'Ed25519', false, ['verify']);
      bom = /^\d{12}$/.test(id) && await crypto.subtle.verify('Ed25519', k, de64(m.assinatura), bytes(`knockway-ponte-v1\n${d.host}\n${d.nonce}\n${d.endereco}\n${id}`));
    } catch {}
    if (!bom) return ws.close(4003, 'assinatura');
    const nome = 'k:' + chave, agora = Date.now();
    const sabe = await this.ctx.storage.get(nome), desde = sabe?.desde ?? agora;
    const outros = this.esperando();
    for (const o of outros.filter(o => o.d.chave === chave)) this.fecha(o.ws, 4001, 'substituido');
    const fila = outros.filter(o => o.d.chave !== chave);
    if (!sabe && fila.filter(o => o.d.origem === d.origem).length >= POR_ORIGEM) return ws.close(4004, 'cheio');
    if (fila.length >= CANDIDATOS) {
      const u = fila.at(-1);
      if (u.d.desde <= desde) return ws.close(4004, 'cheio');
      this.fecha(u.ws, 4004, 'cheio');
    }
    if (!sabe || agora - sabe.visto > 7 * DIA) await this.lembra(nome, { desde, visto: agora });
    ws.serializeAttachment({ t: 'h', chave, id, desde, origem: d.origem });
    ws.send(JSON.stringify({ op: 'ok' }));
  }

  async lembra(nome, v) {
    const l = [...await this.ctx.storage.list({ prefix: 'k:' })].filter(([k]) => k !== nome);
    const velhos = l.filter(([, x]) => v.visto - x.visto > ESQUECE), vivos = l.filter(([, x]) => v.visto - x.visto <= ESQUECE).sort((a, b) => a[1].desde - b[1].desde);
    const sai = [...velhos, ...vivos.slice(GUARDADOS - 1)].map(([k]) => k);
    if (sai.length) await this.ctx.storage.delete(sai);
    await this.ctx.storage.put(nome, v);
  }

  ligar(origem, id, vez) {
    const l = this.esperando();
    l.sort((a, b) => (b.d.id === id) - (a.d.id === id)); // a ordem por antiguidade continua dentro de cada grupo
    if (vez >= l.length) return nega(404, 'fora');
    const c = this.ctx.getWebSockets('c').filter(w => w.readyState === 1).map(w => w.deserializeAttachment());
    if (c.length >= PARES || c.filter(x => x.espera && x.origem === origem).length >= ESPERAS_POR_ORIGEM) return nega(429, 'ocupado');
    const par = sorteio(16), alvo = l[vez].ws, resta = l.length - 1 - vez;
    const [ws, r] = this.aceita(['c', par], { t: 'c', par, origem, resta, espera: true });
    try { alvo.send(JSON.stringify({ op: 'chegou', token: par, origem })); } catch { this.fecha(alvo, 4002, 'mudo'); }
    setTimeout(() => {
      try { if (ws.readyState !== 1 || !ws.deserializeAttachment().espera) return; } catch { return; }
      this.desiste(ws, 'mudo', resta);
      this.fecha(alvo, 4002, 'mudo'); // caiu sem avisar; se estiver vivo, volta a se registrar
    }, 10_000);
    return r;
  }

  desiste(ws, motivo, resta) {
    try { ws.send(JSON.stringify({ op: 'erro', motivo, resta })); } catch {}
    this.fecha(ws, 4005, motivo);
  }

  atender(par) {
    const c = /^[0-9a-f]{32}$/.test(par) && this.ctx.getWebSockets(par).find(w => w.readyState === 1 && w.deserializeAttachment().espera);
    if (!c) return nega(404, 'fora');
    const d = c.deserializeAttachment();
    const [ws, r] = this.aceita([par], { t: 'a', par });
    c.serializeAttachment({ ...d, espera: false });
    this.pares.set(par, [c, ws]);
    ws.send(JSON.stringify({ op: 'pronto' }));
    c.send(JSON.stringify({ op: 'pronto', resta: d.resta }));
    return r;
  }

  outro(ws, par) {
    let l = this.pares.get(par);
    if (!l) { // o objeto dormiu e acordou: a lista em memória se perdeu
      l = this.ctx.getWebSockets(par);
      if (l.length === 2) this.pares.set(par, l);
    }
    return l.find(w => w !== ws && w.readyState === 1);
  }

  async webSocketMessage(ws, m) {
    const d = ws.deserializeAttachment();
    if (d.t === 'c' || d.t === 'a') {
      const o = !d.espera && this.outro(ws, d.par), t = Date.now();
      let r = this.ritmo.get(d.par);
      if (!r || t - r.t > 10_000) this.ritmo.set(d.par, r = { t, n: 0 });
      if (!o || typeof m === 'string' || m.byteLength > QUADRO || ++r.n > RITMO) return this.fim(ws, d, 4006, 'limite');
      return o.send(m);
    }
    let j;
    try { if (typeof m !== 'string' || m.length > 1000) throw 0; j = JSON.parse(m); } catch { return ws.close(4000, 'formato'); }
    if (d.t === 'novo' && j?.op === 'registrar') return this.registrar(ws, d, j);
    if (d.t === 'h' && j?.op === 'recusa' && /^[0-9a-f]{32}$/.test(j.token)) {
      const c = this.ctx.getWebSockets(j.token).find(w => w.deserializeAttachment().espera);
      return c && this.desiste(c, 'recusa', 0);
    }
    if (d.t !== 'h') ws.close(4000, 'formato'); // de quem já se registrou, uma ordem desconhecida é só de um programa mais novo
  }

  fecha(ws, codigo, motivo) { try { ws.close(codigo, motivo); } catch {} }

  fim(ws, d, codigo, motivo) {
    this.fecha(ws, codigo, motivo);
    if (!d?.par) return;
    for (const o of this.ctx.getWebSockets(d.par)) if (o !== ws) this.fecha(o, 1000, 'fim');
    this.pares.delete(d.par); this.ritmo.delete(d.par);
  }
  webSocketClose(ws) { this.fim(ws, ws.deserializeAttachment(), 1000, 'fim'); }
  webSocketError(ws) { this.fim(ws, ws.deserializeAttachment(), 1011, 'erro'); }
}
