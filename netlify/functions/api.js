const { PrismaClient } = require("@prisma/client");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");

const prisma = new PrismaClient();
const SECRET = process.env.SESSION_SECRET;

const json = (status, body) => ({
      statusCode: status,
        headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
});

const sign = (data) => {
      const payload = Buffer.from(JSON.stringify(data)).toString("base64url");
        const sig = crypto.createHmac("sha256", SECRET).update(payload).digest("base64url");
          return `${payload}.${sig}`;
};

const verify = (token) => {
      if (!token || !SECRET) return null;
        const [payload, sig] = token.split(".");
          if (!payload || !sig) return null;
            const expected = crypto.createHmac("sha256", SECRET).update(payload).digest("base64url");
              if (sig.length !== expected.length) return null;
                if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
                  const data = JSON.parse(Buffer.from(payload, "base64url").toString());
                    return data.exp > Date.now() ? data : null;
};

exports.handler = async (event) => {
      const route = event.path.replace(/^\/(\.netlify\/functions\/api|api)/, "");
        const headers = event.headers || {};

          try {
                if (event.httpMethod === "POST" && route === "/login") {
                          const { email = "", password = "" } = JSON.parse(event.body || "{}");
                                const user = await prisma.user.findUnique({
                                            where: { email: email.trim().toLowerCase() },
                                });
                                      if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
                                                return json(401, { error: "Correo o contraseña incorrectos." });
                                      }
                                            const token = sign({ id: user.id, exp: Date.now() + 12 * 3600 * 1000 });
                                                  return json(200, {
                                                            token,
                                                                    user: {
                                                                                  id: user.id,
                                                                                            name: user.name,
                                                                                                      role: user.role,
                                                                                                                mustChangePassword: user.mustChangePassword,
                                                                    },
                                                  });
                }

                    if (event.httpMethod === "GET" && route === "/me") {
                              const auth = headers.authorization || headers.Authorization || "";
                                    const session = verify(auth.replace("Bearer ", ""));
                                          if (!session) return json(401, { error: "Sesión no válida." });
                                                const user = await prisma.user.findUnique({ where: { id: session.id } });
                                                      if (!user) return json(401, { error: "Sesión no válida." });
                                                            return json(200, {
                                                                        id: user.id,
                                                                                name: user.name,
                                                                                        role: user.role,
                                                                                                mustChangePassword: user.mustChangePassword,
                                                            });
                    }

                        return json(404, { error: "Ruta no encontrada." });
          } catch (err) {
                console.error(err);
                    return json(500, { error: "Error del servidor." });
          }
};
                                                                    }
                                }
                }
          }
})