# vijor-totp

Códigos de un solo uso por tiempo (TOTP, RFC 6238) para el segundo factor de inicio de sesión: generar el secreto, armar el `otpauth://` del código QR y verificar el código de la app autenticadora (Google Authenticator, Microsoft Authenticator, 1Password, etc.).

- **Sin dependencias:** solo `node:crypto`.
- Comparación en tiempo constante.
- Ventana de ±1 paso (30 s) para relojes desfasados.
- **Contra repetición:** `verifyTotpStep` devuelve el paso que coincidió; guárdalo y rechaza cualquier código con un paso igual o anterior.
- Distingue un código **vencido** (de hasta unos 5 minutos atrás) de uno **incorrecto**, para mostrar el mensaje correcto.
- Rechaza secretos de menos de 16 bytes (o vacíos) y códigos con un número de dígitos distinto del configurado (6 por defecto).
- Nunca lanza al verificar.

## Instalación

Copia `src/index.ts` a tu proyecto: es un solo archivo, sin dependencias. Sirve tal cual con Node 22.18 o posterior (que ejecuta TypeScript directamente), con `tsx`, Bun, Deno o cualquier bundler (Next.js, Vite, esbuild).

También se puede instalar desde GitHub, pero **Node no ejecuta TypeScript dentro de `node_modules`**. Así instalado, solo funciona a través de un bundler, `tsx` o Bun:

```bash
npm install github:vijor-networks/vijor-totp
```

## Uso

```ts
import { generateTotpSecret, otpauthUrl, verifyTotpStep } from "@vijor-networks/totp";

// Alta del segundo factor
const secret = generateTotpSecret();                    // guárdalo CIFRADO
const uri = otpauthUrl(secret, "ana@example.com", "Mi App"); // conviértelo en QR

// Inicio de sesión
const { result, step } = verifyTotpStep(secret, codigoDelUsuario);
if (result === "ok" && step! > usuario.ultimoPasoTotp) {
  usuario.ultimoPasoTotp = step!;                       // contra repetición
  // entra
} else if (result === "expired") {
  // «Ese código ya venció; usa el que muestra tu app ahora.»
}
```

| Función | Qué hace |
|---|---|
| `generateTotpSecret()` | Secreto aleatorio de 20 bytes en base32 |
| `otpauthUrl(secret, cuenta, emisor)` | URI para el código QR |
| `totpCode(secret, ms?, dígitos?)` | Código de un instante (útil en pruebas) |
| `verifyTotpStep(secret, código, ms?, dígitos?)` | `{ result: "ok" \| "expired" \| "invalid", step }` |
| `verifyTotp(secret, código, ms?)` | `true` solo si es `ok` |
| `base32Encode` / `base32Decode` | Base32 RFC 4648 (acepta minúsculas, espacios y guiones) |

**Limita los intentos.** Un código de 6 dígitos se adivina por fuerza bruta si no hay tope: bloquea o frena después de unos 5 intentos fallidos por usuario.

## Variables y secretos

Esta pieza no lee variables de entorno. El secreto TOTP de cada usuario es un dato sensible: guárdalo cifrado en tu base de datos y nunca lo escribas en los logs.

## Pruebas

```bash
npm test
```

Incluye los vectores oficiales del RFC 6238 (apéndice B).

## Licencia

MIT © 2026 Vijor Networks
