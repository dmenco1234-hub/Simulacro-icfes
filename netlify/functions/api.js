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
const fail = (status, error) => json(status, { error });

/* ---------- Sesión firmada ---------- */

const sign = (data) => crypto.createHmac("sha256", SECRET).update(data).digest("base64url");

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

const currentSession = (event) => verifyToken(readCookie(event.headers, "session"));
const isAdmin = (s) => !!s && s.role === "ADMIN";
const isStudent = (s) => !!s && s.role === "STUDENT";
const body = (event) => {
  try { return JSON.parse(event.body || "{}"); } catch { return {}; }
};
const toArray = (b) => (Array.isArray(b) ? b : [b]);
const normEmail = (e) => String(e || "").trim().toLowerCase();
const publicUser = (u) => ({ id: u.id, name: u.name, role: u.role, mustChangePassword: u.mustChangePassword });

/* ---------- Sesión de usuario ---------- */

async function login(event) {
  if (SECRET.length < 32) return fail(500, "SESSION_SECRET no está configurado correctamente.");
  const { email = "", password = "" } = body(event);
  const user = await prisma.user.findUnique({ where: { email: normEmail(email) } });
  const ok = user && (await bcrypt.compare(String(password), user.passwordHash));
  if (!ok) return fail(401, "Correo o contraseña incorrectos.");
  const token = signToken({ sub: user.id, role: user.role, exp: Date.now() + SESSION_HOURS * 3600 * 1000 });
  return json(200, publicUser(user), {
    "Set-Cookie": `session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_HOURS * 3600}`,
  });
}

async function me(s) {
  if (!s) return fail(401, "No autenticado");
  const user = await prisma.user.findUnique({ where: { id: s.sub } });
  if (!user) return fail(401, "No autenticado");
  return json(200, publicUser(user));
}

async function changeOwnPassword(event, s) {
  if (!s) return fail(401, "No autenticado");
  const pw = String(body(event).password || "");
  if (pw.length < 8) return fail(400, "La contraseña debe tener al menos 8 caracteres.");
  const user = await prisma.user.findUnique({ where: { id: s.sub } });
  if (!user) return fail(401, "No autenticado");
  if (await bcrypt.compare(pw, user.passwordHash)) {
    return fail(400, "La nueva contraseña no puede ser igual a la anterior.");
  }
  await prisma.user.update({
    where: { id: user.id },
    data: { passwordHash: await bcrypt.hash(pw, 12), mustChangePassword: false },
  });
  return json(200, { ok: true });
}

/* ---------- Categorías ---------- */

const DEFAULT_AREAS = [
  { name: "Ciencias Naturales", subs: ["Química", "Física", "Biología", "Biología/Ciencia y tecnología"] },
  { name: "Matemáticas", subs: ["Álgebra", "Geometría", "Estadística"] },
];

async function ensureDefaultAreas() {
  if ((await prisma.area.count()) > 0) return;
  for (const a of DEFAULT_AREAS) {
    await prisma.area.create({
      data: { name: a.name, subcomponents: { create: a.subs.map((name) => ({ name })) } },
    });
  }
}

async function listAreas() {
  await ensureDefaultAreas();
  const areas = await prisma.area.findMany({
    orderBy: { name: "asc" },
    include: {
      _count: { select: { questions: true } },
      subcomponents: { orderBy: { name: "asc" }, include: { _count: { select: { questions: true } } } },
    },
  });
  return json(200, areas.map((a) => ({
    id: a.id,
    name: a.name,
    questionCount: a._count.questions,
    subcomponents: a.subcomponents.map((s) => ({ id: s.id, name: s.name, questionCount: s._count.questions })),
  })));
}

async function createArea(event, s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const name = String(body(event).name || "").trim();
  if (!name) return fail(400, "El nombre es obligatorio");
  try {
    const area = await prisma.area.create({ data: { name } });
    return json(201, { id: area.id, name: area.name });
  } catch (err) {
    if (err.code === "P2002") return fail(409, "Esa área ya existe");
    throw err;
  }
}

async function createSub(event, s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const { areaId, name: raw = "" } = body(event);
  const name = String(raw).trim();
  if (!areaId || !name) return fail(400, "Área y nombre son obligatorios");
  try {
    const sub = await prisma.subcomponent.create({ data: { name, areaId: Number(areaId) } });
    return json(201, { id: sub.id, name: sub.name });
  } catch (err) {
    if (err.code === "P2002") return fail(409, "Ese subcomponente ya existe en el área");
    if (err.code === "P2003") return fail(404, "El área no existe");
    throw err;
  }
}

async function deleteArea(s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const used = await prisma.question.count({ where: { areaId: id } });
  if (used > 0) return fail(409, `No se puede eliminar: hay ${used} preguntas en esta área.`);
  await prisma.$transaction([
    prisma.subcomponent.deleteMany({ where: { areaId: id } }),
    prisma.area.delete({ where: { id } }),
  ]);
  return json(200, { ok: true });
}

async function deleteSub(s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const used = await prisma.question.count({ where: { subcomponentId: id } });
  if (used > 0) return fail(409, `No se puede eliminar: hay ${used} preguntas con este subcomponente.`);
  await prisma.subcomponent.delete({ where: { id } });
  return json(200, { ok: true });
}

/* ---------- Simulacros ---------- */

async function listExams(s) {
  const exams = await prisma.exam.findMany({
    where: isAdmin(s) ? {} : { status: "PUBLISHED" },
    orderBy: { id: "desc" },
    include: { _count: { select: { questions: true, attempts: true } } },
  });
  return json(200, exams.map((e) => ({
    id: e.id,
    title: e.title,
    description: e.description,
    timeLimitMin: e.timeLimitMin,
    status: e.status,
    questionCount: e._count.questions,
    attemptCount: e._count.attempts,
  })));
}

async function getExam(s, id) {
  const exam = await prisma.exam.findUnique({
    where: { id },
    include: { questions: { orderBy: { position: "asc" }, include: { area: true, subcomponent: true } } },
  });
  if (!exam || (!isAdmin(s) && exam.status !== "PUBLISHED")) return fail(404, "Simulacro no encontrado");
  const questions = exam.questions.map((q) => {
    const base = {
      id: q.id,
      position: q.position,
      statement: q.statement,
      imageUrl: q.imageUrl,
      options: q.options,
      area: q.area.name,
      sub: q.subcomponent.name,
    };
    // El estudiante no recibe la respuesta correcta ni la explicación
    return isAdmin(s) ? { ...base, correctIndex: q.correctIndex, explanation: q.explanation } : base;
  });
  return json(200, {
    id: exam.id,
    title: exam.title,
    description: exam.description,
    timeLimitMin: exam.timeLimitMin,
    status: exam.status,
    questions,
  });
}

async function createExam(event, s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const b = body(event);
  const exam = await prisma.exam.create({
    data: {
      title: String(b.title || "").trim() || "Nuevo simulacro",
      description: String(b.description || "").trim() || null,
      timeLimitMin: Math.max(1, Number(b.timeLimitMin) || 60),
      status: "DRAFT",
      createdById: s.sub,
    },
  });
  return json(201, { id: exam.id });
}

async function updateExam(event, s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const b = body(event);
  const exam = await prisma.exam.findUnique({ where: { id }, include: { _count: { select: { questions: true } } } });
  if (!exam) return fail(404, "Simulacro no encontrado");
  const status = b.status === "PUBLISHED" || b.status === "DRAFT" ? b.status : exam.status;
  if (status === "PUBLISHED" && exam._count.questions === 0) {
    return fail(400, "Agrega al menos una pregunta antes de publicar.");
  }
  const title = b.title !== undefined ? String(b.title).trim() : exam.title;
  if (!title) return fail(400, "El título es obligatorio.");
  await prisma.exam.update({
    where: { id },
    data: {
      title,
      status,
      description: b.description !== undefined ? String(b.description).trim() || null : exam.description,
      timeLimitMin: b.timeLimitMin !== undefined ? Math.max(1, Number(b.timeLimitMin) || 1) : exam.timeLimitMin,
    },
  });
  return json(200, { ok: true });
}

/* ---------- Preguntas ---------- */

function checkQuestion(q) {
  if (!String(q.statement || "").trim()) return "falta el enunciado";
  if (!Array.isArray(q.options) || q.options.length !== 4 || q.options.some((o) => !String(o).trim())) {
    return "deben ser 4 opciones completas";
  }
  if (![0, 1, 2, 3].includes(Number(q.correctIndex ?? q.correct))) return "la respuesta correcta debe ser A, B, C o D";
  if (!String(q.explanation || "").trim()) return "la explicación es obligatoria";
  return null;
}

async function resolveTaxonomy(area, sub) {
  const a = await prisma.area.findUnique({ where: { name: String(area || "") }, include: { subcomponents: true } });
  if (!a) return null;
  const sc = a.subcomponents.find((x) => x.name === String(sub || ""));
  return sc ? { areaId: a.id, subcomponentId: sc.id } : null;
}

async function addQuestions(event, s, examId) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const exam = await prisma.exam.findUnique({ where: { id: examId } });
  if (!exam) return fail(404, "Simulacro no encontrado");
  const last = await prisma.question.findFirst({ where: { examId }, orderBy: { position: "desc" } });
  let position = last ? last.position + 1 : 1;

  let created = 0;
  const errors = [];
  const rows = toArray(body(event));
  for (let i = 0; i < rows.length; i++) {
    const q = rows[i];
    let problem = checkQuestion(q);
    let tax = null;
    if (!problem) {
      tax = await resolveTaxonomy(q.area, q.sub);
      if (!tax) problem = "el área o el subcomponente no existen";
    }
    if (problem) {
      errors.push(`Fila ${i + 1}: ${problem}.`);
      continue;
    }
    await prisma.question.create({
      data: {
        examId,
        position: position++,
        statement: String(q.statement).trim(),
        imageUrl: q.imageUrl ? String(q.imageUrl).trim() : null,
        options: q.options.map((o) => String(o).trim()),
        correctIndex: Number(q.correctIndex ?? q.correct),
        explanation: String(q.explanation).trim(),
        areaId: tax.areaId,
        subcomponentId: tax.subcomponentId,
      },
    });
    created++;
  }
  return json(201, { created, errors });
}

async function deleteQuestion(s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  await prisma.question.delete({ where: { id } });
  return json(200, { ok: true });
}

/* ---------- Intentos y resultados ---------- */

const isPerm = (o) => Array.isArray(o) && o.length === 4 && [...o].map(Number).sort().join() === "0,1,2,3";

async function submitAttempt(event, s, examId) {
  if (!isStudent(s)) return fail(403, "Solo estudiantes pueden presentar simulacros");
  const exam = await prisma.exam.findUnique({
    where: { id: examId },
    include: { questions: { orderBy: { position: "asc" }, include: { area: true, subcomponent: true } } },
  });
  if (!exam || exam.status !== "PUBLISHED" || exam.questions.length === 0) {
    return fail(404, "Simulacro no disponible");
  }
  const b = body(event);
  const sent = new Map((Array.isArray(b.answers) ? b.answers : []).map((a) => [Number(a.questionId), a]));

  let correct = 0;
  const rows = exam.questions.map((q) => {
    const a = sent.get(q.id) || {};
    // "order" es el orden en que el estudiante vio las opciones; se guarda tal cual para la revisión
    const order = isPerm(a.order) ? a.order.map(Number) : [0, 1, 2, 3];
    const correctShown = order.indexOf(q.correctIndex);
    const selected = Number.isInteger(a.selected) && a.selected >= 0 && a.selected <= 3 ? a.selected : null;
    const isCorrect = selected === correctShown;
    if (isCorrect) correct++;
    return {
      questionId: q.id,
      position: q.position,
      statement: q.statement,
      options: order.map((i) => q.options[i]),
      correctIndex: correctShown,
      explanation: q.explanation,
      areaName: q.area.name,
      subcomponentName: q.subcomponent.name,
      selectedIndex: selected,
      isCorrect,
    };
  });

  const total = rows.length;
  const attempt = await prisma.attempt.create({
    data: {
      userId: s.sub,
      examId,
      score: Math.round((correct / total) * 100),
      correctCount: correct,
      totalQuestions: total,
      startedAt: new Date(Number(b.startedAt) || Date.now()),
      submittedAt: new Date(),
      answers: { create: rows },
    },
  });
  return json(201, { id: attempt.id, score: attempt.score });
}

async function getAttempt(s, id) {
  const a = await prisma.attempt.findUnique({
    where: { id },
    include: { exam: true, answers: { orderBy: { position: "asc" } } },
  });
  if (!a || (!isAdmin(s) && a.userId !== s.sub)) return fail(404, "Resultado no encontrado");
  return json(200, {
    id: a.id,
    examTitle: a.exam.title,
    score: a.score,
    correctCount: a.correctCount,
    totalQuestions: a.totalQuestions,
    submittedAt: a.submittedAt,
    answers: a.answers.map((x) => ({
      statement: x.statement,
      options: x.options,
      correctIndex: x.correctIndex,
      selectedIndex: x.selectedIndex,
      isCorrect: x.isCorrect,
      explanation: x.explanation,
      area: x.areaName,
      sub: x.subcomponentName,
    })),
  });
}

async function myAttempts(s) {
  if (!s) return fail(401, "No autenticado");
  const list = await prisma.attempt.findMany({
    where: { userId: s.sub },
    orderBy: { submittedAt: "desc" },
    include: { exam: true, answers: true },
  });
  const materias = {};
  list.forEach((a) => a.answers.forEach((x) => {
    if (!materias[x.areaName]) materias[x.areaName] = { ok: 0, total: 0 };
    materias[x.areaName].total++;
    if (x.isCorrect) materias[x.areaName].ok++;
  }));
  return json(200, {
    attempts: list.map((a) => ({ id: a.id, examTitle: a.exam.title, score: a.score, submittedAt: a.submittedAt })),
    materias: Object.entries(materias).map(([area, v]) => ({ area, percent: Math.round((v.ok / v.total) * 100) })),
  });
}

async function ranking(s) {
  if (!s) return fail(401, "No autenticado");
  const attempts = await prisma.attempt.findMany({ select: { userId: true, score: true, user: { select: { name: true } } } });
  const best = {};
  attempts.forEach((a) => {
    if (!best[a.userId] || a.score > best[a.userId].score) {
      best[a.userId] = { userId: a.userId, name: a.user.name, score: a.score };
    }
  });
  return json(200, Object.values(best).sort((x, y) => y.score - x.score));
}

async function examResults(s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const exam = await prisma.exam.findUnique({ where: { id } });
  if (!exam) return fail(404, "Simulacro no encontrado");
  const attempts = await prisma.attempt.findMany({
    where: { examId: id },
    orderBy: { submittedAt: "desc" },
    include: { user: true },
  });
  return json(200, {
    title: exam.title,
    attempts: attempts.map((a) => ({
      id: a.id,
      name: a.user.name,
      email: a.user.email,
      score: a.score,
      submittedAt: a.submittedAt,
    })),
  });
}

/* ---------- Estudiantes ---------- */

async function listStudents(s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const users = await prisma.user.findMany({ where: { role: "STUDENT" }, orderBy: { name: "asc" } });
  return json(200, users.map((u) => ({
    id: u.id,
    name: u.name,
    email: u.email,
    mustChangePassword: u.mustChangePassword,
  })));
}

async function createStudents(event, s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const rows = toArray(body(event));
  let created = 0;
  const errors = [];
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const name = String(r.name || "").trim();
    const email = normEmail(r.email);
    const celular = String(r.celular || "").trim();
    let problem = null;
    if (!name) problem = "falta el nombre";
    else if (!/^\S+@\S+\.\S+$/.test(email)) problem = "correo inválido";
    else if (!/^\d{10}$/.test(celular)) problem = "el celular debe tener 10 dígitos";
    else if (await prisma.user.findUnique({ where: { email } })) problem = "ya existe un usuario con ese correo";
    if (problem) {
      errors.push(`Fila ${i + 1}: ${problem}.`);
      continue;
    }
    await prisma.user.create({
      data: {
        name,
        email,
        role: "STUDENT",
        passwordHash: await bcrypt.hash(celular, 12),
        mustChangePassword: true,
      },
    });
    created++;
  }
  return json(201, { created, errors });
}

async function resetStudent(s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const user = await prisma.user.findUnique({ where: { id } });
  if (!user || user.role !== "STUDENT") return fail(404, "Estudiante no encontrado");
  const temp = crypto.randomBytes(6).toString("base64url");
  await prisma.user.update({
    where: { id },
    data: { passwordHash: await bcrypt.hash(temp, 12), mustChangePassword: true },
  });
  return json(200, { tempPassword: temp });
}

/* ---------- Administradores ---------- */

const tempPassword = () => crypto.randomBytes(6).toString("base64url");

async function listAdmins(s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const users = await prisma.user.findMany({ where: { role: "ADMIN" }, orderBy: { name: "asc" } });
  return json(200, users.map((u) => ({
    id: u.id, name: u.name, email: u.email, mustChangePassword: u.mustChangePassword,
  })));
}

async function createAdmin(event, s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const b = body(event);
  const name = String(b.name || "").trim();
  const email = normEmail(b.email);
  if (!name) return fail(400, "El nombre es obligatorio.");
  if (!/^\S+@\S+\.\S+$/.test(email)) return fail(400, "Correo inválido.");
  if (await prisma.user.findUnique({ where: { email } })) return fail(409, "Ya existe un usuario con ese correo.");
  const temp = tempPassword();
  await prisma.user.create({
    data: { name, email, role: "ADMIN", passwordHash: await bcrypt.hash(temp, 12), mustChangePassword: true },
  });
  return json(201, { email, tempPassword: temp });
}

async function resetUser(s, id, role) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const user = await prisma.user.findUnique({ where: { id } });
  if (!user || user.role !== role) return fail(404, "Usuario no encontrado");
  const temp = tempPassword();
  await prisma.user.update({
    where: { id },
    data: { passwordHash: await bcrypt.hash(temp, 12), mustChangePassword: true },
  });
  return json(200, { tempPassword: temp });
}

/* ---------- Documentos ---------- */

const DOC_TYPES = [
  "application/pdf",
  "image/png",
  "image/jpeg",
  "text/plain",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
];
const MAX_DOC_BYTES = 4 * 1024 * 1024;

async function listDocuments() {
  const docs = await prisma.document.findMany({
    orderBy: { createdAt: "desc" },
    select: {
      id: true, title: true, description: true, fileName: true, sizeBytes: true, createdAt: true,
      uploadedBy: { select: { name: true } },
    },
  });
  return json(200, docs.map((d) => ({
    id: d.id,
    title: d.title,
    description: d.description,
    fileName: d.fileName,
    sizeBytes: d.sizeBytes,
    createdAt: d.createdAt,
    uploadedBy: d.uploadedBy.name,
  })));
}

async function uploadDocument(event, s) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  const b = body(event);
  const title = String(b.title || "").trim();
  const fileName = String(b.fileName || "").trim().slice(0, 200);
  const mimeType = String(b.mimeType || "");
  const base64 = String(b.data || "").replace(/^data:[^;]*;base64,/, "");
  if (!title) return fail(400, "El título es obligatorio.");
  if (!fileName) return fail(400, "Falta el nombre del archivo.");
  if (!DOC_TYPES.includes(mimeType)) return fail(400, "Tipo de archivo no permitido.");
  const buf = Buffer.from(base64, "base64");
  if (buf.length === 0) return fail(400, "El archivo está vacío.");
  if (buf.length > MAX_DOC_BYTES) return fail(413, "El archivo supera 4 MB.");
  const doc = await prisma.document.create({
    data: {
      title,
      description: String(b.description || "").trim() || null,
      fileName,
      mimeType,
      sizeBytes: buf.length,
      data: buf,
      uploadedById: s.sub,
    },
  });
  return json(201, { id: doc.id });
}

async function downloadDocument(id) {
  const doc = await prisma.document.findUnique({ where: { id } });
  if (!doc) return fail(404, "Documento no encontrado");
  const safe = doc.fileName.replace(/[^\w.\- ]/g, "_");
  return {
    statusCode: 200,
    isBase64Encoded: true,
    headers: {
      "Content-Type": doc.mimeType,
      "Content-Disposition": `inline; filename="${safe}"`,
      "Cache-Control": "private, no-store",
    },
    body: Buffer.from(doc.data).toString("base64"),
  };
}

async function deleteDocument(s, id) {
  if (!isAdmin(s)) return fail(403, "Solo administradores");
  await prisma.document.delete({ where: { id } });
  return json(200, { ok: true });
}

/* ---------- Enrutador ---------- */

exports.handler = async (event) => {
  const path = event.path.replace(/^\/\.netlify\/functions\/api/, "").replace(/^\/api/, "");
  const seg = path.split("/").filter(Boolean);
  const m = event.httpMethod;
  const id = Number(seg[1]);
  const s = currentSession(event);

  try {
    if (m === "GET" && seg[0] === "health") {
      await prisma.$queryRaw`SELECT 1`;
      return json(200, { ok: true, database: "conectada", areas: await prisma.area.count() });
    }
    if (m === "POST" && seg[0] === "login") return await login(event);
    if (m === "POST" && seg[0] === "logout") {
      return json(200, { ok: true }, { "Set-Cookie": "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" });
    }
    if (m === "GET" && seg[0] === "me") return await me(s);
    if (m === "POST" && seg[0] === "me" && seg[1] === "password") return await changeOwnPassword(event, s);

    if (!s) return fail(401, "No autenticado");

    if (seg[0] === "areas") {
      if (m === "GET") return await listAreas();
      if (m === "POST") return await createArea(event, s);
      if (m === "DELETE") return await deleteArea(s, id);
    }
    if (seg[0] === "subcomponents") {
      if (m === "POST") return await createSub(event, s);
      if (m === "DELETE") return await deleteSub(s, id);
    }
    if (seg[0] === "exams") {
      if (seg.length === 1 && m === "GET") return await listExams(s);
      if (seg.length === 1 && m === "POST") return await createExam(event, s);
      if (seg.length === 2 && m === "GET") return await getExam(s, id);
      if (seg.length === 2 && m === "PUT") return await updateExam(event, s, id);
      if (seg.length === 3 && seg[2] === "questions" && m === "POST") return await addQuestions(event, s, id);
      if (seg.length === 3 && seg[2] === "attempts" && m === "POST") return await submitAttempt(event, s, id);
      if (seg.length === 3 && seg[2] === "results" && m === "GET") return await examResults(s, id);
    }
    if (seg[0] === "questions" && m === "DELETE") return await deleteQuestion(s, id);
    if (seg[0] === "attempts" && m === "GET") {
      if (seg[1] === "mine") return await myAttempts(s);
      return await getAttempt(s, id);
    }
    if (seg[0] === "ranking" && m === "GET") return await ranking(s);
    if (seg[0] === "students") {
      if (m === "GET") return await listStudents(s);
      if (m === "POST" && seg.length === 1) return await createStudents(event, s);
      if (m === "POST" && seg[2] === "reset") return await resetStudent(s, id);
    }
    if (seg[0] === "admins") {
      if (m === "GET") return await listAdmins(s);
      if (m === "POST" && seg.length === 1) return await createAdmin(event, s);
      if (m === "POST" && seg[2] === "reset") return await resetUser(s, id, "ADMIN");
    }
    if (seg[0] === "documents") {
      if (m === "GET" && seg.length === 1) return await listDocuments();
      if (m === "POST" && seg.length === 1) return await uploadDocument(event, s);
      if (m === "GET" && seg[2] === "file") return await downloadDocument(id);
      if (m === "DELETE") return await deleteDocument(s, id);
    }
    return fail(404, "Ruta no encontrada");
  } catch (err) {
    console.error(err);
    return fail(500, "Error interno del servidor");
  }
};
