# Login con huella o rostro del celular (prototipo)

Prototipo funcional de inicio de sesión biométrico usando **WebAuthn / passkeys**.
Backend en **Python (FastAPI + py_webauthn)** y una página web móvil.

## ¿Por qué no Gradio?

Ni Gradio ni ninguna página web puede leer el sensor de huella o la cámara facial
del celular directamente (y no es deseable: la biometría nunca debe salir del
dispositivo). El estándar que sí lo permite es **WebAuthn**: el navegador le pide
al sistema operativo que verifique al usuario (huella, Face ID, desbloqueo facial
o PIN) y, si es correcto, el chip seguro del teléfono firma un reto del servidor.
El servidor sólo guarda una **llave pública**. Es lo mismo que usan Google, Apple
y los bancos para las "passkeys".

## Estructura

```
login-biometrico/
├── app.py            # API FastAPI: registro, login, sesión
├── requirements.txt
└── static/index.html # Interfaz móvil (registro + "Entrar con huella / Face ID")
```

Los usuarios y credenciales se guardan en SQLite (`usuarios.db`, se crea solo).

## Ejecutar

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

En la computadora abre http://localhost:8000 (WebAuthn acepta `localhost` sin HTTPS;
ahí se usa Windows Hello / Touch ID de la laptop).

## Probarlo desde el celular (requiere HTTPS)

WebAuthn **sólo funciona en HTTPS** (o localhost). Abrir `http://192.168.x.x:8000`
desde el celular **no funciona**. La forma más rápida es un túnel HTTPS gratuito:

**Opción A: Cloudflare Tunnel (sin cuenta)**
```bash
# instalar: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/
cloudflared tunnel --url http://localhost:8000
```
Te da una URL tipo `https://algo-aleatorio.trycloudflare.com`.

**Opción B: ngrok**
```bash
ngrok http 8000
```

Abre esa URL `https://…` en el celular (Chrome en Android, Safari en iPhone):

1. Escribe un usuario y toca **Registrar este celular** → el teléfono pide huella o rostro.
2. Toca **Cerrar sesión**.
3. Toca **Entrar con huella / Face ID** → el teléfono muestra tu cuenta y pide la biometría. Listo.

El dominio del sitio queda grabado en la passkey. Si la URL del túnel cambia (los túneles
gratuitos cambian en cada ejecución), las passkeys anteriores ya no sirven: vuelve a
registrarte o usa un dominio fijo.

### Si la verificación de origen falla detrás de un proxy
La app deduce el dominio de los encabezados `Host` / `X-Forwarded-*`. Si tu proxy no los
envía, fíjalos a mano:
```bash
RP_ID=algo-aleatorio.trycloudflare.com ORIGIN=https://algo-aleatorio.trycloudflare.com \
  uvicorn app:app --host 0.0.0.0 --port 8000
```

## Requisitos en el celular
- Android 9+ con Chrome y huella/rostro/PIN configurado (las passkeys se guardan en el
  Administrador de contraseñas de Google).
- iOS 16+ con Safari y Face ID/Touch ID (las passkeys se guardan en el Llavero de iCloud).

## Qué hace el servidor (flujo)

| Paso | Endpoint | Qué pasa |
|---|---|---|
| Registro 1 | `POST /api/register/start` | Genera un reto aleatorio; exige autenticador **del propio dispositivo** y **verificación de usuario** (biometría/PIN). |
| Registro 2 | `POST /api/register/finish` | Verifica la respuesta y guarda la llave pública. |
| Login 1 | `POST /api/login/start` | Genera un reto. Sin usuario, el celular ofrece las passkeys guardadas para este sitio. |
| Login 2 | `POST /api/login/finish` | Verifica la firma con la llave pública, actualiza el contador y abre sesión (cookie). |
| | `GET /api/me`, `POST /api/logout` | Sesión actual / cerrar sesión. |

## Antes de llevarlo a producción
- Guardar retos y sesiones en Redis o en la BD (hoy están en memoria y se pierden al reiniciar).
- Usar un dominio fijo con HTTPS y fijar `RP_ID` / `ORIGIN` por variables de entorno.
- Ofrecer un método de recuperación (correo, código, segunda passkey) por si el usuario pierde el teléfono.
- Agregar límite de intentos y CSRF si se usa junto a otros formularios.

## Si la app es nativa (no web)

El mismo backend sirve: las apps nativas también pueden usar passkeys
(Android **Credential Manager**, iOS **ASAuthorization**), con lo que el servidor no cambia.
Si sólo se quiere "desbloquear la app" con biometría local (sin validar en el servidor):

- **Android (Kotlin):** `BiometricPrompt` (androidx.biometric)
- **iOS (Swift):** `LocalAuthentication` (`LAContext.evaluatePolicy`)
- **Flutter:** paquete `local_auth`; passkeys con `passkeys` / `credential_manager`
- **React Native / Expo:** `expo-local-authentication`; passkeys con `react-native-passkey`

Lo recomendable para un login real es passkeys (verificación en servidor), no sólo
la biometría local, porque esta última no prueba nada al servidor por sí misma.
