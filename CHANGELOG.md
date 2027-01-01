# Cambios

## 0.16.1 — 2026-12-30

- Evita sugerir otro envío si el servidor de correo aceptó el aviso de acceso antes de un corte al cerrar la conexión.
- Pide comprobar la recepción antes de reenviar un aviso sin confirmación. El panel muestra el mensaje en español, inglés, francés y alemán.
- La consola omite los avisos a cuentas bloqueadas o sin confirmar. Se mantienen los permisos, las sesiones y el esquema de datos.

## 0.16.0 — 2026-12-30

- Permite a cada herramienta comprobar por un canal local la sesión concreta de Account y los permisos vigentes antes de atender una petición privada.
- Si la comprobación no está disponible, la herramienta puede reintentarlo. Sin migraciones, cambios de permisos ni una nueva ruta pública.

## 0.15.2 — 2026-12-28

- Limita la recuperación a una hora desde el envío. Mantiene las 24 horas del registro y la invitación, respetando un plazo más breve si así se configura.
- Rechaza los enlaces al alcanzar el instante de caducidad, aunque el formulario se haya abierto antes. Se mantienen las cuentas, las sesiones y los permisos existentes.

## 0.15.1 — 2026-12-27

- Unifica la navegación con las herramientas. Limita el inicio directo a los accesos vigentes y conserva los destinos públicos cuando no se puede leer el catálogo. Los grupos privados quedan fuera de las listas de la portada.

- Reconoce los nombres completos y los identificadores históricos de SecretDrop y QR-Forge. Si ambos existen, usa los permisos y el cliente del nombre completo.

## 0.15.0 — 2026-12-27

- Renueva el resumen de administración, las solicitudes y las fichas de usuario en cuatro idiomas, con tema claro y oscuro y vistas adaptadas al móvil.
- Permite buscar personas sin tildes y volver a los mismos filtros y página tras revisar una ficha.
- Separa los permisos de las herramientas y los roles. Comprueba que la autorización siga vigente al confirmar una decisión.
- Evita que dos decisiones simultáneas se sobrescriban y permite reintentar el aviso de acceso sin repetir la aprobación.
- Localiza las invitaciones y añade la migración 0015 de actividad y entrega de avisos. Conserva el historial, las cuentas y las sesiones existentes.

## 0.14.0 — 2026-12-26

- Distingue las solicitudes nuevas, pendientes, denegadas y retiradas por herramienta. La migración 0014 conserva el historial.
- Solicita revisión para accesos anteriores sin solicitud si falta la membresía y el mismo cliente tiene un consentimiento revocado. No altera el historial.
- Separa la desconexión voluntaria de la retirada administrativa y evita resolver dos veces una solicitud.
- Conserva el origen al entrar y recuperar la cuenta, aclara los permisos y las sesiones y localiza los correos de alta y recuperación en cuatro idiomas.
- Permite volver a entrar justo después de confirmar un cambio de contraseña o segundo factor.

## 0.13.4 — 2026-12-21

- Añade Games al selector de aplicaciones en los cuatro idiomas.

## 0.13.3 — 2026-12-21

- Añade OneLeft al selector de aplicaciones en los cuatro idiomas.

## 0.13.2 — 2026-12-16

- Abrir el panel de StatusDrop desde el selector. Mantener el estado del
  sistema en el tablero público con o sin sesión en los cuatro idiomas.

## 0.13.1 — 2026-12-15

- Mantener el idioma y el tema al llegar desde las herramientas alojadas y al
  recargar el acceso. Mostrar la K de cinta con animación opcional que respeta
  la preferencia de movimiento reducido.

## 0.13.0 — 2026-12-15

- Nuevo acceso y panel de herramientas. El perfil, la contraseña, la
  verificación en dos pasos, las conexiones y las sesiones tienen su propia vista.
- Solicitudes de acceso, consentimiento y confirmaciones de correo en
  inglés, español, francés y alemán. Se conservan los enlaces a las secciones
  de cuenta y el regreso a la herramienta de origen.
- React genera las plantillas al compilar la interfaz. Go sigue sirviendo los
  formularios y validando permisos y sesiones. Sin migraciones de base de datos.
- La vista local independiente de `cmd/preview` permite recorrer la interfaz con
  datos ficticios y queda fuera del binario de producción.

## 0.12.1 — 2026-12-14

- Conservar el idioma y el tema al abrir las herramientas desde el selector de
  KaiCorp. Se mantienen el acceso, el consentimiento y los permisos actuales.

## 0.12.0 — 2026-12-14

- Cabecera común de KaiCorp Labs, selector de aplicaciones, cambio de idioma
  y temas claro, oscuro y del sistema en inglés, español, francés y alemán.
- La navegación y el panel de herramientas se limitan al catálogo publicado.
  Estado conserva su propio enlace. Se mantienen los permisos y las sesiones.
- Los menús básicos siguen funcionando sin JavaScript. La vista de ejemplo
  se compila por separado del servicio. Sin migraciones de base de datos.

## 0.11.0 — 2026-12-13

- Nueva interfaz para el acceso, el registro, la recuperación, la verificación
  en dos pasos y el panel personal. Incluye tema claro y oscuro, navegación
  adaptable y recursos locales.
- Las pantallas de usuario admiten inglés, español, francés y alemán. El
  selector recuerda el idioma y enlaza con la portada en ese idioma.
- El comando independiente `go run ./cmd/preview` permite revisar el diseño
  con datos ficticios. La imagen de Account solo compila `cmd/account`.
- Cuatro pruebas adicionales de plantillas, idiomas y aislamiento de la demo.
  La suite completa incluye 201 pruebas. Se mantiene la huella de migraciones
  de 0.10.1.

## 0.10.1 — 2026-12-13

Sin cambios de código ni de migraciones: la huella de migraciones
(`io.kaicorp.account.migrations`) es la de la 0.10.0, `94e90579…`. Solo prepara
Account para el despliegue continuo de KaiCorp Labs.

- **`release/deploy.json` con `{"deploy": "auto"}`.**
  - El CD puede promover sola una release cuyas migraciones sean las que ya corren.
  - Si la huella cambia, el CD espera un corte a mano: primero `account migrar`
    con el rol dueño y después la imagen nueva.
- Hasta que el CD adopte Account, las releases se siguen cortando a mano.

## 0.10.0 — 2026-12-13

Trae la migración 0013. Se corta a mano: `account migrar` con el rol dueño y,
después, la imagen nueva.

- **Selector de apps y pie desde `account.grupos`.**
  - Salen las herramientas (`tipo = 'herramienta'` con `url`), por `orden`, con
    60 s de caché.
  - Dar de alta una herramienta ya no pide una release de Account.
  - Sin almacén (pruebas unitarias), se usa la lista fija de antes (#27).
- **`/api/session` abre CORS con credenciales** a `ACCOUNT_SESSION_ORIGINS` y al
  origen `https` de cada herramienta de `account.grupos` (#27).
- **La migración 0013 protege ese catálogo:**
  - el rol de la app, `account`, solo puede cambiar `cliente_id`, que es lo único
    que escribe, al vincular un cliente OAuth;
  - `url` admite vacía o `https://<nombre>.kaicorplabs.com`, sin puerto, ruta ni
    usuario.

  Antes, con `update` en toda la tabla, quien tuviera el rol de la app podía
  apuntar una `url` a un dominio ajeno y leer `/api/session` desde allí con la
  sesión de la persona. `db/bootstrap.sql` da ya el permiso reducido.
- **`smtp_configured` dice la verdad.**
  - Sin `ACCOUNT_SMTP_*`, el servidor guardaba un `*correo.Remitente` nil dentro
    de una interfaz, que no compara igual a nil.
  - Por eso `/api/health` decía `smtp_configured: true`, y los avisos por correo
    fallaban con `ErrSinRemitente` en vez de saltarse.
  - Con SMTP configurado, como en producción, no cambia nada.
- **Opciones nuevas, que no cambian nada si no se ponen** (#27):
  - `ACCOUNT_GOTRUE_CA_FILE`: una CA privada solo para el cliente de GoTrue, sin
    tocar las raíces del proceso;
  - `ACCOUNT_SMTP_REQUIRED=1`: el arranque falla si no hay SMTP.
- **Endurecimiento** (#27):
  - HSTS con una `ACCOUNT_PUBLIC_URL` HTTPS;
  - la cookie de aviso se llama `__Host-account_flash` en HTTPS;
  - las cabeceras de correo no admiten saltos de línea, y los límites MIME y el
    `Message-ID` son aleatorios;
  - los cerrojos MFA son un conjunto fijo.
- **CI.**
  - La imagen pasa Trivy antes de subir a GHCR y lleva la etiqueta
    `io.kaicorp.account.migrations` (#27).
  - Renovate extiende el preset de `kaicorplabs-ci` (#28).
  - La suite completa son 197 pruebas, con el detector de carreras y PostgreSQL.

## 0.9.2 — 2026-12-06

- **TripPanel en el selector de apps y en el pie.** Va detrás de LinkUp, como
  en kaicorplabs.com y en las seis herramientas, que ya lo listan desde el
  05-12. Con sesión, el enlace del selector lleva `/?sso=1`, igual que el de
  las demás; TripPanel ya lo entiende y entra directo por Account.
- Sólo cambia `internal/web/templates/layout.html`, y un test comprueba los dos
  enlaces con y sin sesión. Sin cambios en la base, las rutas ni la política de
  consentimiento.

## 0.9.1 — 2026-12-05

- **`/cuenta/`, con barra, lleva a la cuenta.** TripPanel, DocDrop, QR Forge,
  SecretDrop y PixelForge enlazan «Your account» a
  `https://account.kaicorplabs.com/cuenta/`, y esa ruta daba el 404 de la app:
  sólo existía `/cuenta` exacto. Ahora `GET /cuenta/` redirige con 301 a
  `/cuenta`, que pide entrar si no hay sesión. Se arregla aquí y no en el
  env-file de cada herramienta, porque cambiar un valor de ese fichero bloquea
  su corte en el CD. Ninguna otra ruta bajo `/cuenta/` cambia.

## 0.9.0 — 2026-12-05

Primera versión desde 0.8.0. Recoge la auditoría de seguridad de octubre, el
aspecto común de KaiCorp Labs y una revocación que de verdad cierra sesiones.
Trae las migraciones 0002 a 0012.

- **Revocar una membresía cierra las sesiones de esa herramienta.** GoTrue no
  mira los consentimientos al renovar un refresh token. El corte dependía de una
  guarda en la base que respondía con un 500 sin borrar la sesión, así que el
  token revivía si la membresía volvía. Con la migración 0012, la revocación
  borra en la misma transacción las sesiones de la persona para el cliente OAuth
  de la herramienta. La siguiente renovación recibe un 400
  `refresh_token_not_found`, y volver a conceder la membresía no la resucita. Un
  access token ya emitido vale hasta que caduca (#21).
- **Auditoría de seguridad.** Los detalles están en `SECURITY.md`.
  - *Contraseñas con prueba reciente.* Elegirla en el alta o en una invitación,
    o cambiarla en una recuperación, exige una capacidad de un solo uso, de
    cinco minutos y para ese propósito. Ninguna sirve como sesión. Un cambio
    normal pide la contraseña actual. Cambiarla rota la credencial y cierra las
    demás sesiones.
  - *Presupuesto compartido para los intentos de contraseña.* Se guarda en
    PostgreSQL, por cuenta y por cuenta y cliente, así que cambiar de IP, de
    proceso o de réplica no lo reinicia. La espera crece hasta 60 s y la
    respuesta es un 429 con `Retry-After`.
  - *Sesiones selladas.* Los tokens se guardan cifrados y ligados a su tipo, a
    la persona, al nivel AAL y a su fila. Las cookies de sesión y los tokens
    CSRF van firmados. Cerrar la sesión de alguien desde administración fija un
    corte por persona que también deja fuera los tokens del proveedor emitidos
    antes.
  - *Enlaces de correo.* Se confirman en un formulario con CSRF antes de cambiar
    de cuenta. `static/js/email-link.js` saca la capacidad del fragmento de la
    URL y la borra del historial. En el cambio de correo seguro, las dos
    confirmaciones se serializan.
  - *Redirecciones de vuelta.* Se normalizan antes de validarlas.
  - *Autoridad repartida en la base.* `account` solo tiene DML.
    `account_migrator` es el dueño del esquema y solo se usa para migrar.
    `account_hook`, sin login, es el dueño de las cinco funciones
    `SECURITY DEFINER` que usa el proveedor. La revocación de membresías y la
    aprobación de consentimientos se serializan.
  - *Los roles no se piden.* Cada grupo guarda su tipo, y por defecto es un rol
    no solicitable. Ni un rol ni el grupo de administración se pueden pedir,
    aunque sus banderas estén mal.
- **Aspecto común de KaiCorp Labs.** Marca editorial, selector de apps y modo
  claro y oscuro (`static/js/theme.js`). Con sesión, los enlaces del selector
  llevan `?sso=1` para entrar directo con la sesión de Account.
- **`/api/session` responde según el origen.** A una herramienta le dice si la
  persona tiene acceso (`granted`, `pending`, `requestable` o `invite_only`) y
  le da el enlace a Account. Al portal le da las listas de hosts concedidos y
  pendientes.
- **Imágenes y CI.**
  - Las imágenes linux/amd64 y linux/arm64 se construyen en máquinas nativas,
    sin QEMU.
  - El runtime está fijado al índice de Alpine 3.24.2, y Go pasa a 1.27.4 por
    arreglos de la biblioteca estándar.
  - Una release se construye sin caché.
  - Antes de publicar se verifican el índice OCI y la huella del SQL embebido
    (#17).
  - La CI corre la suite completa, 185 pruebas, con el detector de carreras.

Al actualizar desde 0.8.0:

- Detén la app y vuelve a aplicar `db/bootstrap.sql` como superusuario, con
  las dos contraseñas de rol. Después ejecuta `account migrar` una vez, con
  `ACCOUNT_MIGRATION_DATABASE_URL`. Quita esa variable antes de arrancar,
  porque el arranque la rechaza.
- La migración 0010 cierra una vez las sesiones locales, y se rechazan las
  cookies sin firma: todo el mundo tiene que volver a entrar. Despliégala sin
  réplicas viejas en marcha.
- La migración 0007 marca como rol no solicitable todo grupo sin tipo. Vuelve a
  cargar el SQL de los grupos con `tipo` explícito antes de arrancar.
  `ACCOUNT_ADMIN_GROUP` tiene que existir como rol no solicitable.

## 0.8.0 — 2026-09-12

- **Reenviar una invitación, desde la ficha de la persona.** Repetir la
  invitación ya reenviaba el correo y conservaba id y membresías, pero nada en
  el panel lo decía, así que en la práctica no existía: el 12-09 hubo cuatro
  invitaciones caducadas y quien administra no tenía forma de saber que bastaba
  con repetirlas. Ahora, en `/admin/cuenta/{id}` de quien no ha aceptado, hay una
  tarjeta con el botón y la explicación de qué cambia y qué no.
- **Cuándo se invitó a cada quien.** La ficha dice «invited 3 days ago» y la
  fecha exacta; la lista de `/admin` acompaña el «Unconfirmed» con el día. Sin
  ese dato, «sin confirmar» no distingue a quien se invitó esta mañana de quien
  lleva un mes con un enlace muerto.
- No se afirma si el enlace ha caducado, a propósito: el plazo lo fija GoTrue
  con `GOTRUE_MAILER_OTP_EXP` y no esta aplicación, así que una etiqueta aquí
  podría desincronizarse y mentir. Reenviar es inofensivo en cualquier caso.

## 0.7.0 — 2026-09-11

- Passkeys como segundo factor, opcionales, junto al autenticador TOTP. Se dan de
  alta en Seguridad («Add a passkey»: el navegador pide huella, cara, PIN o
  llave) y al entrar se ofrecen antes que el código; quien tenga las dos cosas
  elige. GoTrue las guarda como factores `webauthn` (hacen falta
  `GOTRUE_MFA_WEB_AUTHN_ENROLL_ENABLED` y `_VERIFY_ENABLED`); el RP ID es el
  host público de la app.
- El primer y único script: `static/js/passkey.js`, porque WebAuthn sólo existe
  en el navegador. Convierte las opciones de GoTrue, llama a
  `navigator.credentials` y envía la credencial por el formulario; sin red
  desde el navegador. La CSP pasa de `script-src 'none'` a `'self'`; nada inline.
- La forma de la API WebAuthn de GoTrue 2.189 va en camelCase (`rpId`,
  `rpOrigins`) y con `type` create/request, al revés que el resto: está en el
  cliente, con cómo se averiguó.

## 0.6.0 — 2026-09-11

- Cambio de correo desde Seguridad. GoTrue manda un enlace a la dirección vieja
  y otro a la nueva (cambio seguro, el valor por defecto) y no cambia nada hasta
  que se abren los dos; por eso no se vuelve a pedir la contraseña: quien robe
  una sesión no tiene el buzón viejo. `/verificar` distingue el primer enlace
  («one confirmed, one to go») del segundo, que pone el correo nuevo en las
  sesiones de la app y vuelve a Seguridad. Tres intentos cada diez minutos por IP.
- La plantilla `cambio-correo.html` habla a las dos direcciones (dice de cuál a
  cuál, y a quién se envió con `SendingTo`).

## 0.5.0 — 2026-09-10

- Invitar desde `/admin`: el correo y las herramientas que tendrá al llegar.
  GoTrue manda el enlace y las membresías quedan puestas, sin nada que aprobar.
  Invitar a quien aún no ha aceptado reenvía sobre la misma cuenta; a quien ya
  tiene cuenta se le conceden las herramientas desde su ficha.
- Cuentas sin confirmar: las que se registraron solas y no confirmaron el correo
  en `ACCOUNT_UNCONFIRMED_DAYS` días (14 por defecto; 0 desactiva) se borran una
  vez al día, con su rastro en la app. Las invitadas no se tocan. `account
  purgar [--de-verdad]` lo hace a mano y enseña qué borraría.
- Línea de órdenes: `ver <correo>` (estado, membresías, solicitudes, sesiones y
  grants, en columnas con tabulador y primera palabra fija, para personas y para
  herramientas), `borrar <correo> [--de-verdad]` (el rastro en la app y la cuenta
  en GoTrue; en seco por defecto), `revocar <correo> todo` (todas las
  membresías, sus grants y todas las sesiones), `bloquear` y `desbloquear`.
- Los correos llevan la paleta de la web: fondo `#05070d`, tarjeta `#0c1019`,
  acento `#45e0f5`, textos `#e6ecf5` / `#9fb0c8` / `#6b7c94`.
- Una prueba compila todas las plantillas con el layout y falla si hay una
  plantilla fuera de la lista (el «plantilla desconocida» de 0.3.3).

## 0.4.3 — 2026-09-10

- El consentimiento comprueba la autorización antes de pedir que se entre: sin
  `authorization_id` explica que no hay nada que autorizar, y una autorización
  caducada lo dice al momento en vez de después de un login inútil.

## 0.4.2 — 2026-09-10

- Revisión de redirecciones. Quien confirma el correo de una cuenta nueva
  aterriza en sus herramientas (donde toca pedir la primera), no en la página de
  la web desde la que se registró; si venía de una herramienta sigue al
  consentimiento como antes. `/registro` con sesión ya abierta vuelve a donde se
  iba, no a la portada. `Sign out` sin sesión (enlace de la web con la sesión
  ya caducada) vuelve a la web, no a la portada de la cuenta.
- «Send the confirmation again» (`/reenviar`): desde la página de «check your
  inbox» y desde el error de entrada, para quien no encuentra el correo de
  confirmación; responde igual exista o no la cuenta.

## 0.4.1 — 2026-09-10

- Sin cambios: la etiqueta se puso sobre la 0.4.0 por error, antes de que los
  cambios de arriba estuvieran en el árbol. La imagen es idéntica a la 0.4.0.

## 0.4.0 — 2026-09-10

- Aviso por correo cuando se concede un acceso a mano: al aprobar una solicitud
  o conceder una herramienta desde el panel o la línea de órdenes, la persona
  recibe «Your access to <Tool> is ready» con el enlace a la herramienta. La app
  lo manda por SMTP con STARTTLS (`ACCOUNT_SMTP_HOST`, `_PORT`, `_USER`,
  `_PASS`, `_FROM`); sin esas variables se concede igual y el panel lo dice. Los
  roles y las concesiones automáticas no avisan: los roles no abren nada y en
  las automáticas la persona está delante.

## 0.3.8 — 2026-09-09

- Administración: la tabla de clientes OAuth se explica. Cada herramienta abre
  con un cliente, la fila dice qué grupo hace falta; el cliente sale por su
  nombre (el identificador, pequeño y debajo), los roles no llevan cliente ni
  formulario, y el desplegable es «Change» con el cliente actual
  preseleccionado, o «Link» cuando falta. La cifra de arriba cuenta
  herramientas, no grupos.

## 0.3.7 — 2026-09-09

- Las tarjetas de autenticación llevan el material de la tarjeta del hero de la
  web: degradado, sombra cian y el foco difuminado de la esquina.

## 0.3.6 — 2026-09-09

- Las pantallas de una sola tarjeta (entrar, registro, recuperación, segundo
  factor, consentimiento, confirmaciones) van centradas en escritorio; estaban
  pegadas a la izquierda.

## 0.3.5 — 2026-09-09

- `form-action` de la CSP admite el dominio de la casa y sus subdominios. Chrome
  aplica esa directiva también a la redirección que responde a un formulario, y
  con `'self'` a secas bloqueaba la vuelta a la herramienta tras el
  consentimiento OAuth y la vuelta a la web pública tras entrar o salir: la
  persona se quedaba en la página, con el envío hecho, sin ningún aviso. Lo cazó
  la primera prueba con un navegador de verdad desde la web; los recorridos con
  un cliente HTTP seguían las redirecciones sin esa regla.

## 0.3.4 — 2026-09-09

- `GET /salir` no estaba en la lista de plantillas y respondía «plantilla
  desconocida»: el «Sign out» de la web pública caía ahí.
- `next` admite URLs https de la casa (kaicorplabs.com y sus subdominios): quien
  entra, se registra o sale desde la web pública vuelve a la web pública, y no a
  la portada de la cuenta. Todo lo que no sea de la casa sigue siendo «/».

## 0.3.3 — 2026-09-09

- `account invitar <correo> [grupo…]`: crea la cuenta por invitación (GoTrue
  envía el correo con la plantilla de la casa) y concede los grupos de una vez.
  Es la manera de traer a quien viene de otro proveedor con su `sub` definitivo
  antes de que entre, para remapear sus datos de un solo golpe.
- Quien llega por el enlace de invitación va a Seguridad a elegir contraseña,
  con el aviso de por qué: sin ella no podría volver a entrar.

## 0.3.2 — 2026-09-09

- Los enlaces de los correos llevaban una barra invertida delante de cada `&`
  (`\&type=signup`): el navegador mandaba `type=signup\` y la app respondía
  «This link is not one we sent». Lo cazó el primer registro real; los
  recorridos de prueba no lo vieron porque usaban enlaces generados por la API
  de administración, no el correo.

## 0.3.1 — 2026-09-09

- La barra a 320 px: «Sign in» se esconde por debajo de 420 px (queda «Create
  account», y la portada de la app ofrece las dos cosas), como hace la web con
  su enlace «Account». Lo cazó el barrido de anchuras de la web.

## 0.3.0 — 2026-09-09

- La misma hoja que la web pública: `account.css` copia las primitivas de
  `site.css` de kaicorplabs.com (fondo, barra, secciones, hero, botones,
  tarjetas, píldoras, pie) y añade sólo lo que la web no tiene. La barra lleva
  las mismas secciones que la web y, a la derecha, la sesión. Fuera
  `kaicorp.css` y `landing-polish.css`.
- «Keep me signed in»: una casilla al entrar alarga la sesión a
  `ACCOUNT_SESSION_REMEMBER_DAYS` (30 por defecto, 1 a 90) en vez de las
  `ACCOUNT_SESSION_TTL_HOURS`. Sobrevive al segundo factor.
- `GET /api/session`: la web pública pregunta si quien mira tiene sesión y
  enseña su nombre en la cabecera. Sólo contesta con CORS a los orígenes de la
  casa (`ACCOUNT_SESSION_ORIGINS`; por defecto el dominio padre del
  `ACCOUNT_PUBLIC_URL`). Devuelve nombre y si administra; nada más.
- `GET /salir`: página de confirmación, para que la web pueda enlazar «Sign
  out» sin que un GET cierre sesiones.
- Las herramientas enseñan su dominio en el pie de la tarjeta, como las
  tarjetas de proyectos de la web.

## 0.2.0 — 2026-09-09

- Rediseño de todas las pantallas con la composición de la casa: portada con
  su demostración de la lista de herramientas y «cómo funciona»; entrada,
  registro, recuperación, segundo factor y consentimiento como una tarjeta
  centrada; herramientas como tarjetas con estado y monograma; seguridad y
  administración con cabecera de página, cifras, tablas apilables en móvil,
  píldoras de estado y vacíos explicados. Sin JavaScript, como antes.
- La hoja compartida mezcla colores en oklch y Chrome desplaza el tono hacia el
  rojo sobre superficies casi neutras: tarjetas y campos llevan su propia
  mezcla en srgb.
- La portada de quien ha entrado cuenta las herramientas concedidas y las que
  esperan; la administración, las solicitudes pendientes y los grupos con
  cliente.

## 0.1.2 — 2026-09-09

- La capa de producto que faltaba en la hoja de estilos: fuentes autoalojadas,
  base, cabecera, pie, menú de cuenta, botones y formularios sobre los tokens
  de la casa. Hasta ahora la app servía sólo las primitivas de marca y sus
  clases propias, y la página salía con la letra y los enlaces del navegador.

## 0.1.1 — 2026-09-09

- Primera imagen firmada: el repositorio pasa a público.

## 0.1.0 — 2026-09-09

- Primera versión: registro con confirmación, entrada, TOTP, recuperación,
  consentimiento OAuth con política de membresía, solicitudes con aprobación
  humana la primera vez, administración, plantillas de correo, sonda de salud.
