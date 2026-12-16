/*
  Quadro de Cangas: servidor da página.
  Confere o código de cada aluno e a senha da Gestão, entrega a cada pessoa só o que ela pode ver
  e faz todas as gravações no banco. O banco fica fechado para acesso direto pela página.

  Variáveis na Cloudflare (Workers > projeto-canga > Configurações > Variáveis e segredos):
    SUPABASE_SECRET_KEY  (segredo) chave secreta do projeto na Supabase
    GESTAO_SENHA         (segredo) senha da aba Gestão
    SUPABASE_URL         (texto, já vem no wrangler.jsonc)
*/

const DATA_KEY = "chivunk_v2";
const AUTH_KEY = "chivunk_auth";
const TABLE = "app_state";
const ALUNO_DIAS = 180;
const GESTAO_DIAS = 30;
const MAX_FALHAS = 5;
const BLOQUEIO_MIN = 15;

/* ---------------- utilidades ---------------- */
const enc = new TextEncoder();
function json(body, status = 200){
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}
function erro(status, mensagem){ return json({ ok: false, erro: mensagem }, status); }
function b64url(bytes){
  let s = "";
  bytes.forEach(b => { s += String.fromCharCode(b); });
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str){
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while(str.length % 4) str += "=";
  return Uint8Array.from(atob(str), c => c.charCodeAt(0));
}
function iguais(a, b){
  if(a.length !== b.length) return false;
  let r = 0;
  for(let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function normName(s){
  return (s || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase()
    .replace(/[^a-z ]/g, " ").trim().replace(/\s+/g, " ");
}
const LIGACOES = new Set(["da", "de", "do", "dos", "das", "e"]);
function tokens(s){ return normName(s).split(" ").filter(t => t && !LIGACOES.has(t)); }

/* semana ISO pelo horário de Brasília, igual à da página */
function semanaAtual(){
  const br = new Date(Date.now() - 3 * 3600 * 1000);
  const d = new Date(Date.UTC(br.getUTCFullYear(), br.getUTCMonth(), br.getUTCDate()));
  const dayNum = (d.getUTCDay() + 6) % 7;
  d.setUTCDate(d.getUTCDate() - dayNum + 3);
  const firstThursday = new Date(Date.UTC(d.getUTCFullYear(), 0, 4));
  const weekNum = 1 + Math.round(((d - firstThursday) / 86400000 - 3 + ((firstThursday.getUTCDay() + 6) % 7)) / 7);
  return d.getUTCFullYear() + "-S" + String(weekNum).padStart(2, "0");
}

/* ---------------- banco ---------------- */
function sbHeaders(env, extra = {}){
  return {
    apikey: env.SUPABASE_SECRET_KEY,
    Authorization: "Bearer " + env.SUPABASE_SECRET_KEY,
    "Content-Type": "application/json",
    ...extra
  };
}
function sbUrl(env, query){ return `${env.SUPABASE_URL}/rest/v1/${TABLE}?${query}`; }

async function lerLinha(env, key){
  const r = await fetch(sbUrl(env, `key=eq.${encodeURIComponent(key)}&select=value`), { headers: sbHeaders(env) });
  if(!r.ok) throw new Error("banco " + r.status + " " + (await r.text()).slice(0, 200));
  const rows = await r.json();
  if(!rows.length || rows[0].value == null) return null;
  return typeof rows[0].value === "string" ? JSON.parse(rows[0].value) : rows[0].value;
}

/* grava só se ninguém gravou no meio do caminho (controle pelo campo rev) */
async function gravarDados(env, novo, revLida){
  const filtro = (revLida == null) ? "value->>rev=is.null" : `value->>rev=eq.${encodeURIComponent(String(revLida))}`;
  novo.rev = (Number(revLida) || 0) + 1;
  const r = await fetch(sbUrl(env, `key=eq.${DATA_KEY}&${filtro}`), {
    method: "PATCH",
    headers: sbHeaders(env, { Prefer: "return=representation" }),
    body: JSON.stringify({ value: novo, updated_at: new Date().toISOString() })
  });
  if(!r.ok) throw new Error("banco " + r.status + " " + (await r.text()).slice(0, 200));
  const rows = await r.json();
  return Array.isArray(rows) && rows.length === 1;
}

async function gravarAuth(env, auth){
  const r = await fetch(sbUrl(env, "on_conflict=key"), {
    method: "POST",
    headers: sbHeaders(env, { Prefer: "resolution=merge-duplicates,return=minimal" }),
    body: JSON.stringify({ key: AUTH_KEY, value: auth, updated_at: new Date().toISOString() })
  });
  if(!r.ok) throw new Error("banco " + r.status + " " + (await r.text()).slice(0, 200));
}
async function lerAuth(env){
  const a = (await lerLinha(env, AUTH_KEY)) || {};
  if(!a.codes || typeof a.codes !== "object") a.codes = {};
  if(!a.fails || typeof a.fails !== "object") a.fails = {};
  return a;
}

/* altera os dados com nova tentativa automática se houve gravação no meio */
async function alterarDados(env, alterar){
  for(let i = 0; i < 4; i++){
    const dados = await lerLinha(env, DATA_KEY);
    if(!dados) throw new Error("dados não encontrados");
    const rev = dados.rev == null ? null : dados.rev;
    const resultado = await alterar(dados);
    if(resultado && resultado.erro) return resultado;
    if(await gravarDados(env, dados, rev)) return resultado || { ok: true };
    await new Promise(r => setTimeout(r, 150 + Math.random() * 300));
  }
  throw new Error("muitas gravações ao mesmo tempo");
}

/* ---------------- sessões ---------------- */
async function chaveSessao(env){
  const base = await crypto.subtle.digest("SHA-256", enc.encode("cangas-sessao|" + env.SUPABASE_SECRET_KEY + "|" + env.GESTAO_SENHA));
  return crypto.subtle.importKey("raw", base, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
async function assinar(env, payload){
  const corpo = b64url(enc.encode(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await chaveSessao(env), enc.encode(corpo)));
  return corpo + "." + b64url(sig);
}
async function lerSessao(env, request){
  const h = request.headers.get("authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  const [corpo, sig] = token.split(".");
  if(!corpo || !sig) return null;
  const certo = b64url(new Uint8Array(await crypto.subtle.sign("HMAC", await chaveSessao(env), enc.encode(corpo))));
  if(!iguais(certo, sig)) return null;
  let p;
  try{ p = JSON.parse(new TextDecoder().decode(b64urlDecode(corpo))); }catch(e){ return null; }
  if(!p || !p.exp || Date.now() > p.exp) return null;
  return p;
}

/* ---------------- alunos ---------------- */
function todosAlunos(dados){
  const out = [];
  (dados.cangas || []).forEach(c => (c.students || []).forEach(s => out.push({ ...s, cangaId: c.id, cangaLabel: c.label })));
  return out;
}
function acharPorNome(dados, nome){
  const t = tokens(nome);
  if(!t.length) return [];
  return todosAlunos(dados).filter(s => {
    const st = tokens(s.name);
    return st[0] === t[0] && t.every(x => st.includes(x));
  });
}

/* o que um aluno pode ver */
function dadosDoAluno(dados, aluno){
  const fechados = new Set((dados.simulados || []).filter(s => !s.isOpen && s.answerKey).map(s => s.id));
  return {
    rev: dados.rev,
    cangas: (dados.cangas || []).map(c => ({
      id: c.id, label: c.label,
      students: (c.students || []).map(s => ({ id: s.id, name: s.name, whatsapp: c.id === aluno.cangaId ? (s.whatsapp || "") : "" }))
    })),
    checkins: (dados.checkins || []).map(ci => ({
      id: ci.id, date: ci.date, week: ci.week, called: ci.called, cangaId: ci.cangaId, cangaLabel: ci.cangaLabel,
      studentId: ci.studentId, studentName: ci.studentName, hoursDone: ci.hoursDone, hoursPlan: ci.hoursPlan, workouts: ci.workouts
    })),
    simulados: (dados.simulados || []).map(s => ({ ...s, answerKey: s.isOpen ? null : s.answerKey })),
    simuladoAnswers: (dados.simuladoAnswers || []).filter(a => a.studentId === aluno.id || fechados.has(a.simuladoId)),
    simuladoEssays: dados.simuladoEssays || [],
    studentGoals: dados.studentGoals || []
  };
}

function gerarCodigo(usados){
  for(let i = 0; i < 500; i++){
    const n = crypto.getRandomValues(new Uint32Array(1))[0] % 10000;
    const c = String(n).padStart(4, "0");
    if(usados.has(c)) continue;
    if(/^(\d)\1{3}$/.test(c)) continue;
    if("0123456789".includes(c) || "9876543210".includes(c)) continue;
    if(/^(19|20)\d\d$/.test(c)) continue;
    return c;
  }
  throw new Error("sem códigos livres");
}

/* ---------------- rotas ---------------- */
async function rotas(request, env, url){
  const metodo = request.method;
  const caminho = url.pathname;

  if(caminho === "/api/saude") return json({ ok: true, configurado: !!(env.SUPABASE_SECRET_KEY && env.GESTAO_SENHA) });
  if(!env.SUPABASE_SECRET_KEY || !env.GESTAO_SENHA) return erro(503, "Servidor ainda não configurado.");

  let corpo = {};
  if(metodo === "POST"){
    try{ corpo = await request.json(); }catch(e){ return erro(400, "Pedido inválido."); }
  }

  /* entrada do aluno: nome + código */
  if(caminho === "/api/entrar" && metodo === "POST"){
    const nome = String(corpo.nome || "").slice(0, 120);
    const codigo = String(corpo.codigo || "").replace(/\D/g, "").slice(0, 8);
    const dados = await lerLinha(env, DATA_KEY);
    const auth = await lerAuth(env);
    const candidatos = acharPorNome(dados, nome);
    if(!candidatos.length || codigo.length !== 4) return erro(401, "Nome ou código não conferem.");
    const agora = Date.now();
    const livres = candidatos.filter(c => !(auth.fails[c.id] && auth.fails[c.id].ate > agora));
    if(!livres.length) return erro(429, `Muitas tentativas erradas. Espere ${BLOQUEIO_MIN} minutos e tente de novo.`);
    const certo = livres.find(c => auth.codes[c.id] && iguais(auth.codes[c.id].code, codigo));
    if(!certo){
      livres.forEach(c => {
        const f = auth.fails[c.id] || { n: 0, ate: 0 };
        f.n += 1;
        if(f.n >= MAX_FALHAS){ f.ate = agora + BLOQUEIO_MIN * 60000; f.n = 0; }
        auth.fails[c.id] = f;
      });
      await gravarAuth(env, auth);
      return erro(401, "Nome ou código não conferem.");
    }
    if(auth.fails[certo.id]){ delete auth.fails[certo.id]; await gravarAuth(env, auth); }
    const token = await assinar(env, { t: "a", sid: certo.id, v: auth.codes[certo.id].v || 1, exp: agora + ALUNO_DIAS * 86400000 });
    return json({ ok: true, token, nome: certo.name });
  }

  /* entrada da Gestão */
  if(caminho === "/api/gestao/entrar" && metodo === "POST"){
    const senha = String(corpo.senha || "");
    const auth = await lerAuth(env);
    const agora = Date.now();
    const f = auth.fails.__gestao || { n: 0, ate: 0 };
    if(f.ate > agora) return erro(429, `Muitas tentativas erradas. Espere ${BLOQUEIO_MIN} minutos.`);
    if(!iguais(senha, env.GESTAO_SENHA)){
      f.n += 1;
      if(f.n >= MAX_FALHAS){ f.ate = agora + BLOQUEIO_MIN * 60000; f.n = 0; }
      auth.fails.__gestao = f;
      await gravarAuth(env, auth);
      return erro(401, "Senha incorreta.");
    }
    if(auth.fails.__gestao){ delete auth.fails.__gestao; await gravarAuth(env, auth); }
    return json({ ok: true, token: await assinar(env, { t: "g", exp: agora + GESTAO_DIAS * 86400000 }) });
  }

  /* daqui para baixo, só com sessão válida */
  const sessao = await lerSessao(env, request);
  if(!sessao) return erro(401, "Sessão expirada. Entre de novo.");
  const gestao = sessao.t === "g";

  let aluno = null;
  if(!gestao){
    const [dados, auth] = await Promise.all([lerLinha(env, DATA_KEY), lerAuth(env)]);
    aluno = todosAlunos(dados).find(s => s.id === sessao.sid);
    const cod = auth.codes[sessao.sid];
    if(!aluno || !cod || (cod.v || 1) !== sessao.v) return erro(401, "Seu acesso mudou. Entre de novo com o código novo.");
    if(caminho === "/api/estado" && metodo === "GET"){
      return json({ ok: true, papel: "aluno", eu: { id: aluno.id, name: aluno.name, cangaId: aluno.cangaId, cangaLabel: aluno.cangaLabel }, dados: dadosDoAluno(dados, aluno) });
    }
  }

  if(caminho === "/api/estado" && metodo === "GET" && gestao){
    const dados = await lerLinha(env, DATA_KEY);
    return json({ ok: true, papel: "gestao", eu: null, dados });
  }

  /* check-in do próprio aluno */
  if(caminho === "/api/checkin" && metodo === "POST"){
    if(gestao) return erro(403, "O check-in é feito pelo aluno.");
    const horas = Math.round(Math.min(120, Math.max(0, Number(corpo.hoursDone) || 0)) * 2) / 2;
    const falou = corpo.called === true;
    const semana = semanaAtual();
    const res = await alterarDados(env, (d) => {
      const s = todosAlunos(d).find(x => x.id === aluno.id);
      if(!s) return { erro: "Aluno não encontrado." };
      if(!Array.isArray(d.checkins)) d.checkins = [];
      const antes = d.checkins.length;
      d.checkins = d.checkins.filter(ci => !(ci.studentId === s.id && ci.week === semana));
      const atualizado = d.checkins.length < antes;
      d.checkins.push({
        id: "chk" + Date.now() + "-" + Math.random().toString(36).slice(2, 8),
        studentId: s.id, studentName: s.name, cangaId: s.cangaId, cangaLabel: s.cangaLabel,
        week: semana, date: new Date().toISOString(), hoursDone: horas, called: falou
      });
      return { ok: true, atualizado, semana };
    });
    if(res.erro) return erro(400, res.erro);
    return json(res);
  }

  /* respostas de simulado do próprio aluno */
  if(caminho === "/api/simulado" && metodo === "POST"){
    if(gestao) return erro(403, "As respostas são enviadas pelo aluno.");
    const res = await alterarDados(env, (d) => {
      const sim = (d.simulados || []).find(s => s.id === corpo.simuladoId);
      if(!sim) return { erro: "Simulado não encontrado." };
      if(!sim.isOpen) return { erro: "O lançamento deste simulado está fechado." };
      const respostas = {};
      const entrada = corpo.answers && typeof corpo.answers === "object" ? corpo.answers : {};
      for(let i = 1; i <= (sim.numQuestions || 0); i++){
        const v = entrada[String(i)];
        if(["A", "B", "C", "D", "E"].includes(v)) respostas[String(i)] = v;
      }
      if(!Array.isArray(d.simuladoAnswers)) d.simuladoAnswers = [];
      const idx = d.simuladoAnswers.findIndex(a => a.simuladoId === sim.id && a.studentId === aluno.id);
      const registro = {
        id: idx >= 0 ? d.simuladoAnswers[idx].id : "sa" + Date.now() + Math.random().toString(36).slice(2, 8),
        simuladoId: sim.id, studentId: aluno.id, studentName: aluno.name, cangaLabel: aluno.cangaLabel,
        answers: respostas, submittedAt: new Date().toISOString()
      };
      if(idx >= 0) d.simuladoAnswers[idx] = registro; else d.simuladoAnswers.push(registro);
      return { ok: true };
    });
    if(res.erro) return erro(400, res.erro);
    return json(res);
  }

  /* ---------- só Gestão ---------- */
  if(!gestao) return erro(403, "Área só da Gestão.");

  if(caminho === "/api/gestao/salvar" && metodo === "POST"){
    const novo = corpo.dados;
    if(!novo || typeof novo !== "object" || !Array.isArray(novo.cangas) || !Array.isArray(novo.checkins)) return erro(400, "Dados inválidos.");
    const revLida = novo.rev == null ? null : novo.rev;
    const ok = await gravarDados(env, novo, revLida);
    if(!ok) return json({ ok: false, conflito: true }, 409);
    return json({ ok: true, rev: novo.rev });
  }

  if(caminho === "/api/gestao/codigos" && (metodo === "GET" || metodo === "POST")){
    const dados = await lerLinha(env, DATA_KEY);
    const auth = await lerAuth(env);
    const alunos = todosAlunos(dados);
    if(metodo === "POST"){
      const usados = new Set(Object.values(auth.codes).map(c => c.code));
      const alvo = corpo.studentId ? alunos.filter(s => s.id === corpo.studentId) : alunos.filter(s => !auth.codes[s.id]);
      alvo.forEach(s => {
        const antigo = auth.codes[s.id];
        if(antigo) usados.delete(antigo.code);
        const code = gerarCodigo(usados);
        usados.add(code);
        auth.codes[s.id] = { code, v: (antigo ? (antigo.v || 1) : 0) + 1, em: new Date().toISOString() };
        delete auth.fails[s.id];
      });
      await gravarAuth(env, auth);
    }
    return json({
      ok: true,
      alunos: alunos.map(s => ({
        studentId: s.id, name: s.name, cangaLabel: s.cangaLabel, whatsapp: s.whatsapp || "",
        code: auth.codes[s.id] ? auth.codes[s.id].code : null
      }))
    });
  }

  return erro(404, "Rota não encontrada.");
}

export default {
  async fetch(request, env){
    const url = new URL(request.url);
    if(url.pathname.startsWith("/api/")){
      try{
        return await rotas(request, env, url);
      }catch(e){
        console.error(e && e.stack || e);
        return erro(500, "Não deu para completar agora. Tente de novo em alguns segundos.");
      }
    }
    return env.ASSETS.fetch(request);
  }
};
