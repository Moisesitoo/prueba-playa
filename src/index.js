import { DurableObject } from "cloudflare:workers";
import * as wa from "@simplewebauthn/server";
const NOMBRES = ["Moisés", "Grisbel"], MES = 30 * 864e5;
const json = (d, status = 200, cookie) => new Response(JSON.stringify(d), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...(cookie !== undefined && { "set-cookie": `s=${cookie}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${cookie ? MES / 1000 : 0}` }) } });
const huella = async t => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)));

export default {
  fetch(req, env) {
    const url = new URL(req.url), origen = req.headers.get("Origin");
    if (url.pathname !== "/ws" && !url.pathname.startsWith("/api/")) return new Response("No encontrado", { status: 404 });
    if (origen && origen !== url.origin) return new Response("Prohibido", { status: 403 });
    return env.SALA.get(env.SALA.idFromName("playa")).fetch(req);
  }
};

export class Sala extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS chat (id INTEGER PRIMARY KEY AUTOINCREMENT, cid TEXT UNIQUE, yo TEXT, texto TEXT, t INTEGER)");
  }
  async quien(token) {
    if (!token) return {};
    for (const yo of NOMBRES) {
      const ses = await this.ctx.storage.get("ses:" + yo), pend = await this.ctx.storage.get("pend:" + yo);
      const espera = pend && pend.exp > Date.now();
      if (ses?.id === token && ses.exp > Date.now()) return { yo, estado: espera ? "codigo" : "dentro" };
      if (espera && pend.id === token) return { yo, estado: "codigo" };
    }
    return {};
  }
  async limite(clave, correcto) {
    const i = (await this.ctx.storage.get("int:" + clave)) || { n: 0, hasta: 0 };
    if (i.hasta > Date.now()) return "Demasiados intentos. Espera un rato.";
    if (correcto) { await this.ctx.storage.delete("int:" + clave); return null; }
    i.n++;
    if (i.n % 5 === 0) i.hasta = Date.now() + 9e5 * 2 ** (i.n / 5 - 1);
    await this.ctx.storage.put("int:" + clave, i);
    return "Código incorrecto.";
  }
  async secreto(clave, escrito, real) {
    if (!real) return "Falta configurarlo en Cloudflare.";
    const [a, b] = [await huella(String(escrito)), await huella(real)];
    return this.limite(clave, crypto.subtle.timingSafeEqual(a, b));
  }
  avisar(yo, dato, menos) {
    for (const ws of this.ctx.getWebSockets(yo)) if (ws !== menos && ws.readyState === 1) ws.send(JSON.stringify(dato));
  }
  async fetch(req) {
    const url = new URL(req.url), ruta = url.pathname, st = this.ctx.storage;
    const token = req.headers.get("Cookie")?.match(/(?:^|; )s=([\w-]+)/)?.[1];
    const yo0 = await this.quien(token);
    if (ruta === "/ws") return this.entrar(req, yo0, token);
    if (ruta === "/api/estado") {
      if (yo0.estado === "dentro") await st.put("ses:" + yo0.yo, { id: token, exp: Date.now() + MES });
      return json(yo0, 200, yo0.yo ? token : undefined);
    }
    if (req.method !== "POST") return json({ error: "No válido" }, 405);
    const m = await req.json().catch(() => ({})), rp = { expectedOrigin: url.origin, expectedRPID: url.hostname };

    if (ruta === "/api/salir") {
      if (yo0.yo) {
        const ses = await st.get("ses:" + yo0.yo);
        await st.delete(ses?.id === token ? ["ses:" + yo0.yo, "pend:" + yo0.yo] : ["pend:" + yo0.yo]);
        if (ses?.id === token) for (const ws of this.ctx.getWebSockets(yo0.yo)) ws.close(4001, "salir");
      }
      return json({}, 200, "");
    }
    if (ruta === "/api/codigo") {
      if (yo0.estado !== "codigo") return json({ error: "La solicitud venció. Entra otra vez." }, 401);
      const error = await this.secreto("codigo:" + yo0.yo, m.codigo, this.env.CODIGO);
      if (error) return json({ error }, 401);
      const ses = await st.get("ses:" + yo0.yo);
      await st.put("ses:" + yo0.yo, { id: token, exp: Date.now() + MES });
      await st.delete("pend:" + yo0.yo);
      if (ses?.id !== token) for (const ws of this.ctx.getWebSockets(yo0.yo)) ws.close(4001, "otro dispositivo");
      return json({ yo: yo0.yo, estado: "dentro" }, 200, token);
    }
    if (!NOMBRES.includes(m.yo)) return json({ error: "No válido" }, 400);
    const creds = (await st.get("cred:" + m.yo)) || [];
    if (ruta === "/api/opciones") {
      const alta = m.alta !== undefined;
      if (alta) {
        const error = await this.secreto("alta", m.alta, this.env.CLAVE_ALTA);
        if (error) return json({ error }, 401);
      } else if (!creds.length) return json({ error: "Primero activa este aparato." }, 404);
      const sel = { rpID: url.hostname, userVerification: "required" };
      const options = alta
        ? await wa.generateRegistrationOptions({ rpName: "Little Paradise", rpID: url.hostname, userName: m.yo, authenticatorSelection: { residentKey: "preferred", userVerification: "required" } })
        : await wa.generateAuthenticationOptions({ ...sel, allowCredentials: creds.map(c => ({ id: c.id, transports: c.transports })) });
      await st.put("reto:" + options.challenge, { yo: m.yo, alta, exp: Date.now() + 12e4 });
      return json({ alta, options });
    }
    if (ruta === "/api/verificar") {
      const reto = await st.get("reto:" + m.reto);
      await st.delete("reto:" + m.reto);
      if (!reto || reto.yo !== m.yo || reto.exp < Date.now()) return json({ error: "Tardó demasiado. Intenta otra vez." }, 401);
      try {
        if (reto.alta) {
          const r = await wa.verifyRegistrationResponse({ response: m.resp, expectedChallenge: m.reto, ...rp });
          if (!r.verified) throw 0;
          creds.push(r.registrationInfo.credential);
        } else {
          const credential = creds.find(c => c.id === m.resp.id);
          const r = await wa.verifyAuthenticationResponse({ response: m.resp, expectedChallenge: m.reto, credential, ...rp });
          if (!r.verified) throw 0;
          credential.counter = r.authenticationInfo.newCounter;
        }
      } catch { return json({ error: "No se pudo comprobar tu identidad." }, 401); }
      await st.put("cred:" + m.yo, creds);
      const nuevo = crypto.randomUUID(), ses = await st.get("ses:" + m.yo);
      if (ses && ses.exp > Date.now() && ses.id !== token) {
        await st.put("pend:" + m.yo, { id: nuevo, exp: Date.now() + 12e4 });
        this.avisar(m.yo, { codigo: true });
        return json({ yo: m.yo, estado: "codigo" }, 200, nuevo);
      }
      await st.put("ses:" + m.yo, { id: nuevo, exp: Date.now() + MES });
      return json({ yo: m.yo, estado: "dentro" }, 200, nuevo);
    }
    return json({ error: "No encontrado" }, 404);
  }
  entrar(req, { yo, estado }, token) {
    if (req.headers.get("Upgrade") !== "websocket" || estado !== "dentro") return new Response("Sin acceso", { status: 401 });
    const [cliente, servidor] = Object.values(new WebSocketPair());
    for (const ws of this.ctx.getWebSockets(yo)) ws.close(4000, "otra ventana");
    this.ctx.acceptWebSocket(servidor, [yo]);
    servidor.serializeAttachment({ yo });
    for (const ws of this.ctx.getWebSockets()) {
      const d = ws.deserializeAttachment();
      if (d.yo !== yo && d.pos && ws.readyState === 1) servidor.send(JSON.stringify(d.pos));
    }
    const historial = this.ctx.storage.sql.exec("SELECT * FROM chat ORDER BY id DESC LIMIT 50").toArray().reverse();
    servidor.send(JSON.stringify({ historial }));
    return new Response(null, { status: 101, webSocket: cliente });
  }
  webSocketMessage(ws, texto) {
    let m;
    try { m = JSON.parse(texto); } catch { return; }
    const { yo } = ws.deserializeAttachment(), sql = this.ctx.storage.sql;
    if (typeof m.chat === "string" && typeof m.cid === "string") {
      const limpio = m.chat.trim().slice(0, 500);
      if (!limpio) return;
      sql.exec("INSERT OR IGNORE INTO chat (cid, yo, texto, t) VALUES (?, ?, ?, ?)", m.cid, yo, limpio, Date.now());
      const msg = sql.exec("SELECT * FROM chat WHERE cid = ?", m.cid).one();
      for (const otro of this.ctx.getWebSockets()) if (otro.readyState === 1) otro.send(JSON.stringify({ msg }));
      return;
    }
    if (![m.x, m.z, m.r].every(Number.isFinite)) return;
    const pos = { yo, x: m.x, z: m.z, r: m.r };
    ws.serializeAttachment({ yo, pos });
    for (const n of NOMBRES) if (n !== yo) this.avisar(n, pos);
  }
  webSocketClose(ws) {
    const { yo } = ws.deserializeAttachment();
    if (this.ctx.getWebSockets(yo).some(o => o !== ws && o.readyState === 1)) return;
    for (const n of NOMBRES) if (n !== yo) this.avisar(n, { yo, fuera: true });
  }
}
