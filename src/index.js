import { DurableObject } from "cloudflare:workers";
const NOMBRES = ["Moisés", "Grisbel"];

export default {
  fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== "/ws") return new Response("No encontrado", { status: 404 });
    if (req.headers.get("Upgrade") !== "websocket" || !NOMBRES.includes(url.searchParams.get("yo")))
      return new Response("Petición no válida", { status: 400 });
    return env.SALA.get(env.SALA.idFromName("playa")).fetch(req);
  }
};

export class Sala extends DurableObject {
  fetch(req) {
    const yo = new URL(req.url).searchParams.get("yo");
    const [cliente, servidor] = Object.values(new WebSocketPair());
    // Primero se acepta la conexión nueva; solo después se le puede enviar algo.
    this.ctx.acceptWebSocket(servidor, [yo]);
    servidor.serializeAttachment({ yo });
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === servidor || ws.readyState !== 1) continue;
      const d = ws.deserializeAttachment();
      if (d.yo === yo) ws.close(4000, "otro dispositivo");
      else if (d.pos) servidor.send(JSON.stringify(d.pos));
    }
    return new Response(null, { status: 101, webSocket: cliente });
  }
  webSocketMessage(ws, texto) {
    let m;
    try { m = JSON.parse(texto); } catch { return; }
    if (![m.x, m.z, m.r].every(Number.isFinite)) return;
    const { yo } = ws.deserializeAttachment();
    const pos = { yo, x: m.x, z: m.z, r: m.r };
    ws.serializeAttachment({ yo, pos });
    this.avisar(ws, pos);
  }
  webSocketClose(ws, codigo) {
    if (codigo !== 4000) this.avisar(ws, { yo: ws.deserializeAttachment().yo, fuera: true });
  }
  avisar(origen, dato) {
    for (const ws of this.ctx.getWebSockets())
      if (ws !== origen && ws.readyState === 1) ws.send(JSON.stringify(dato));
  }
}
