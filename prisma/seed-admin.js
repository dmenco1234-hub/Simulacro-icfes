const { PrismaClient, Role } = require("@prisma/client");
const bcrypt = require("bcryptjs");

const prisma = new PrismaClient();

(async () => {
  const email = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
    const password = process.env.ADMIN_PASSWORD || "";
      const name = process.env.ADMIN_NAME || "Administrador";

        if (!email.includes("@") || password.length < 8) {
            throw new Error("Define ADMIN_EMAIL y ADMIN_PASSWORD (mínimo 8 caracteres).");
              }

                const passwordHash = await bcrypt.hash(password, 12);

                  const admin = await prisma.user.upsert({
                      where: { email },
                          update: { passwordHash, role: Role.ADMIN },
                              create: { email, name, role: Role.ADMIN, passwordHash, mustChangePassword: false },
                                });

                                  console.log(`Administrador listo: ${admin.email}`);
                                  })()
                                    .catch((err) => {
                                        console.error(err.message);
                                            process.exitCode = 1;
                                              })
                                                .finally(() => prisma.$disconnect());