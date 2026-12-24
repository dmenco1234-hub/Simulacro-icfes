const { PrismaClient } = require("@prisma/client");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

const prisma = new PrismaClient();
const SECRET = process.env.SESSION_SECRET || "";
const SESSION_HOURS = 8;

const json = (status, body, headers = {}) => ({
  statusCode: status,
  headers: { "Content-Type": "application/json", ...headers },
  body: JSON.stringify(body),
});

const sign = (data) =>
  crypto.createHmac("sha256", SECRET).update(data).digest("base64url");

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${data}.${sign(data)}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expected = sign(data);
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
  return payload.exp > Date.now() ? payload : null;
}

function readCookie(headers, name) {
  const raw = headers.cookie || headers.Cookie || "";
  const found = raw.split(";").map((c) => c.trim()).find((c) => c.startsWith(name + "="));
  return found ? found.slice(name.length + 1) : null;
}

const publicUser = (u) => ({
  id: u.id,
  name: u.name,
  role: u.role,
  mustChangePassword: u.mustChangePassword,
});

async function login(event) {
  if (SECRET.length < 32) {
    return json(500, { error: "SESSION_SECRET no está configurado correctamente." });
  }
  const { email = "", password = "" } = JSON.parse(event.body || "{}");
  const user = await prisma.user.findUnique({
    where: { email: String(email).trim().toLowerCase() },
  });
  // Mismo mensaje exista o no el correo, para no revelar cuentas
  const ok = user && (await bcrypt.compare(String(password), user.passwordHash));
  if (!ok) return json(401, { error: "Correo o contraseña incorrectos." });

  const token = signToken({
    sub: user.id,
    role: user.role,
    exp: Date.now() + SESSION_HOURS * 3600 * 1000,
  });
  return json(200, publicUser(user), {
    "Set-Cookie": `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_HOURS * 3600}`,
  });
}

async function me(event) {
  const payload = verifyToken(readCookie(event.headers, "session"));
  if (!payload) return json(401, { error: "No autenticado" });
  const user = await prisma.user.findUnique({ where: { id: payload.sub } });
  if (!user) return json(401, { error: "No autenticado" });
  return json(200, publicUser(user));
}

exports.handler = async (event) => {
  const path =
    event.path
      .replace(/^\/\.netlify\/functions\/api/, "")
      .replace(/^\/api/, "") || "/";
  const method = event.httpMethod;

  try {
    if (method === "GET" && path === "/health") {
      await prisma.$queryRaw`SELECT 1`;
      const areas = await prisma.area.count();
      return json(200, { ok: true, database: "conectada", areas });
    }
    if (method === "POST" && path === "/login") return await login(event);
    if (method === "GET" && path === "/me") return await me(event);
    if (method === "POST" && path === "/logout") {
      return json(200, { ok: true }, {
        "Set-Cookie": "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
      });
    }
    return json(404, { error: "Ruta no encontrada" });
  } catch (err) {
    console.error(err);
    return json(500, { error: "Error interno del servidor" });
  }
};
