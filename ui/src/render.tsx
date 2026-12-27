import { readFileSync, writeFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";

// Sólo se compilan las instrucciones de las plantillas. Go evalúa cada
// expresión al servir la página, con el escape contextual de html/template.
const target = "../internal/web/templates/";
const blocks: string[] = [];
function raw(template: string) {
  return "__ACCOUNT_" + (blocks.push(template) - 1) + "__";
}
const g = (expr: string) => raw("{{" + expr + "}}");
const t = (key: string) => g("$.T." + key);
const ic = (name: string) => g('template "ic" "' + name + '"');
const badge = (name: string) => g('template "badge" "' + name + '"');
const slot = (name: string) => g('template "' + name + '" .');
const form = (name: string) => raw(readFileSync("src/forms/" + name + ".html", "utf8").trim());
function markup(element: ReactNode) {
  return renderToStaticMarkup(element)
    .replace(/<\/(section|aside|nav|form|article|header|h1|h2|p|fieldset|ul)>/g, "</$1>\n")
    .replace(/__ACCOUNT_(\d+)__/g, (_, i) => blocks[Number(i)]);
}
function page(name: string, element: ReactNode) {
  writeFileSync(
    target + name + ".html",
    '{{define "content"}}\n{{/* Generada por ui/src/render.tsx. */}}\n' +
      markup(element).trim() +
      "\n{{end}}\n",
  );
}
function When({
  test,
  children,
  otherwise,
}: {
  test: string;
  children: ReactNode;
  otherwise?: ReactNode;
}) {
  return (
    <>
      {g("if " + test)}
      {children}
      {otherwise != null && (
        <>
          {g("else")}
          {otherwise}
        </>
      )}
      {g("end")}
    </>
  );
}
function Demo() {
  return (
    <When test=".Preview">
      <span className="demo">{t("Demo")}</span>
    </When>
  );
}
function Gateway() {
  return (
    <div className="shell portal">
      <div className="welcome">
        <div className="constellation" aria-hidden="true">
          <div className="orbit">
            <i />
            <i />
            <i />
          </div>
          <div className="sculpture">
            <span className="kc-ribbon">
              <img src={"/static/studio/k-ribbon-v1.svg?v=" + g(".AssetVersion")} alt="" decoding="sync" />
            </span>
          </div>
          <div className="satellites">
            {["docdrop", "secretdrop", "tabup", "trippanel", "qr-forge", "linkup"].map((name) => (
              <span key={name}>{badge(name)}</span>
            ))}
          </div>
        </div>
        <div className="tagline">
          <p>
            {t("Top")}
            <br />
            <em>{t("Bottom")}</em>
          </p>
          <p>{t("Pitch")}</p>
        </div>
      </div>
      <section className="paper">
        <div className="entry-label">
          <div className="kicker">{ic("keyhole")} KaiCorp Account</div>
          <Demo />
        </div>
        <When test=".Origen">
          <div className="access-origin">
            {g('template "badge" .Origen.Slug')}
            <span>{t("FromTool")} <strong>{g(".Origen.Name")}</strong></span>
          </div>
        </When>
        {slot("content")}
      </section>
    </div>
  );
}
const settings = [
  ["profile", "profile", "Profile"],
  ["password-change", "lock", "Password"],
  ["security", "shield", "Factor"],
  ["connected", "app", "Connected"],
  ["sessions", "monitor", "Sessions"],
];
function Sidebar({ home = false }) {
  return (
    <aside className="rail">
      <div className="person">
        <div className="portrait" aria-hidden="true">
          {g(".T.Inicial .User.Nombre")}
        </div>
        <div>
          <strong>{g("or .User.Nombre .T.Profile")}</strong>
          <small>{g(".User.Email")}</small>
        </div>
      </div>
      <nav className="account-links" aria-label={t("Account")}>
        <a className={home ? "chosen" : "tools-link"} aria-current={home ? "page" : undefined} href="/">
          {ic("grid")}
          {t("MyTools")}
        </a>
        {settings.map(([id, icon, label]) => {
          const item = (current = false) => (
            <a
              className={"to-" + id}
              aria-current={current ? "page" : undefined}
              href={"/cuenta?tab=" + id}
            >
              {ic(icon)}
              {t(label)}
            </a>
          );
          return (
            <When key={id} test={'eq .Section "' + id + '"'} otherwise={item()}>
              {item(true)}
            </When>
          );
        })}
        <When test=".IsAdmin">
          <a href="/admin">
            {ic("settings")}
            {t("Admin")}
          </a>
        </When>
      </nav>
      <div className="exit">{slot("logout")}</div>
    </aside>
  );
}
function PageTitle({ label, children }: { label: string; children: ReactNode }) {
  return (
    <header className="page-title">
      <div className="kicker">
        <i />
        {t(label)}
        <Demo />
      </div>
      <h1>{children}</h1>
    </header>
  );
}
function ToolTitle() {
  return (
    <div className="tool-title">
      <strong>{g(".Titulo")}</strong>
      <small>{g("$.T.Descripcion $.Lang .Titulo .Descripcion")}</small>
    </div>
  );
}
function ToolAction({retry = false}: {retry?: boolean}) {
  return (
    <When test=".Solicitable" otherwise={<span className="pending">{ic("lock")}{t("Invite")}</span>}>
      <When test="$.Preview" otherwise={
        <form method="post" action={"/solicitar/" + g(".Nombre")}>
          {raw('<input type="hidden" name="_csrf" value="{{$.CSRF}}">')}
          <button className="btn btn-ghost btn-sm" type="submit">
            {ic("plus")}
            {retry ? t("RetryReview") : <When test=".Automatica" otherwise={t("Request")}>{t("Add")}</When>}
            <span className="visually-hidden"> · {g(".Titulo")}</span>
          </button>
        </form>
      }>
        <a className="btn btn-ghost btn-sm" href={"/?add=" + g(".Nombre")}>{ic("plus")}{t("Add")}</a>
      </When>
    </When>
  );
}
function Requests() {
  return (
    <When test=".Revisiones">
      <section className="available review-list" aria-labelledby="request-title">
        <div className="section-line">
          <h2 id="request-title">{t("Requests")}<span>{g(".Revisiones")}</span></h2>
          <a href="/">{t("CheckStatus")}</a>
        </div>
        {g("range .Herramientas")}
        <When test="and (not .Miembro) .Estado">
          <div className="offer request-row" data-state={g(".Estado")}>
            {g('template "badge" ($.T.App .Titulo)')}
            <div className="tool-title">
              <strong>{g(".Titulo")}</strong>
              <small><When test=".Pendiente" otherwise={
                <When test='eq .Estado "revisar"' otherwise={
                  <When test='eq .Estado "retirada"' otherwise={t("Declined")}>{t("Withdrawn")}</When>
                }>{t("NeedsReview")}</When>
              }>{t("PendingTitle")}</When></small>
            </div>
            <When test=".Pendiente" otherwise={<ToolAction retry />}>
              <span className="pending">{ic("clock")}{t("Waiting")}</span>
            </When>
          </div>
        </When>
        {g("end")}
      </section>
    </When>
  );
}
function Tools() {
  const icon = g('template "badge" ($.T.App .Titulo)');
  return (
    <div className="shell hub">
      <Sidebar home />
      <div className="workspace">
        <PageTitle label="MyTools">
          {t("Greeting")}
          <When test=".User.Nombre">
            , <em>{g(".User.Nombre")}</em>
          </When>
          .
        </PageTitle>
        {slot("notices")}
        <Requests />
        <section className="collection">
          <div className="section-line">
            <h2>
              {t("Apps")}
              <span>{g(".Concedidas")}</span>
            </h2>
            <a href={g(".Web") + "/projects/"}>
              {t("Catalog")}
              {ic("arrow")}
            </a>
          </div>
          <div className="products">
            {g("range .Herramientas")}
            <When test=".Miembro">
              <When
                test="and .URL (not .EsRol)"
                otherwise={
                  <div className="product role">
                    {badge("shield")}
                    <div className="tool-title">
                      <strong>{g(".Titulo")}</strong>
                      <small>
                        <When test=".EsRol" otherwise={t("Off")}>
                          {t("Role")}
                        </When>
                      </small>
                    </div>
                    <When test='and .EsRol (eq .Nombre "account-admin")'>
                      <a href="/admin">{t("Open")}</a>
                    </When>
                  </div>
                }
              >
                <a className="product tile" data-app={g("$.T.App .Titulo")} href={raw('{{if or (eq .Nombre "statusdrop") (eq .Nombre "oneleft") (eq .Nombre "games")}}{{index $.Nav.Links .Nombre}}{{else}}{{.SSOURL}}{{end}}')}>
                  <div className="card-top">
                    {icon}
                    {ic("arrow")}
                  </div>
                  <ToolTitle />
                </a>
              </When>
            </When>
            {g("end")}
          </div>
          <When test="and (not .Concedidas) (not .Revisiones)">
            <div className="first-use">
              {ic("grid")}
              {t("Empty")}
            </div>
          </When>
        </section>
        <When test=".Disponibles">
          <section className="available">
            <h2>{t("Available")}</h2>
            <p><When test=".TieneHerramienta" otherwise={t("Approval")}>{t("MoreInfo")}</When></p>
            <div>
              {g("range .Herramientas")}
              <When test="and (not .Miembro) (not .Estado)">
                <div className="offer">
                  {icon}
                  <ToolTitle />
                  <ToolAction />
                </div>
              </When>
              {g("end")}
            </div>
          </section>
        </When>
        <When test=".Standalone">
          <p className="try">
            <a href="/solicitud">
              {ic("plus")}
              {t("TryRequest")}
            </a>
          </p>
        </When>
        <p className="data-info">
          {ic("shield")}
          <span>
            {t("GrantInfo")} <a href="/cuenta?tab=connected">{t("Connected")}</a>. <a href={g(".Web") + "/privacy/"}>{t("PrivacyInfo")} →</a>
          </span>
        </p>
      </div>
    </div>
  );
}
function Preferences() {
  return (
    <div className="shell hub settings" data-section={g(".Section")}>
      {settings.map(([id]) => (
        <span key={id} id={id} className="anchor" />
      ))}
      <Sidebar />
      <div className="workspace">
        <div className="kicker">
          <i />
          {t("Account")}
          <Demo />
        </div>
        {slot("notices")}
        {settings.map(([id, icon, label]) => (
          <section className={"pref pref-" + id} key={id}>
            <header className="pref-head">
              <h1>{t(label)}</h1>
              {id === "security" && (
                <When test="ne .VerifiedFactor nil">
                  <When
                    test=".VerifiedFactor"
                    otherwise={
                      <span className="pending">
                        {ic("shield")}
                        {t("MFAOff")}
                      </span>
                    }
                  >
                    <span className="pending verified">
                      {ic("check")}
                      {t("MFAOn")}
                    </span>
                  </When>
                </When>
              )}
            </header>
            <div className="card">
              <div className="body">
                <div className="stamp">{ic(icon)}</div>
                {raw("{{if .Preview}}<fieldset disabled>{{end}}")}
                {form(id)}
                {raw("{{if .Preview}}</fieldset>{{end}}")}
              </div>
            </div>
          </section>
        ))}
        <When test=".Preview">
          <p className="preview-info">
            {ic("lock")}
            {t("ReadOnly")}
          </p>
        </When>
      </div>
    </div>
  );
}
function SignIn() {
  return (
    <>
      <h1>
        <When test=".DocReturn" otherwise={t("Login")}>
          {g(".Nav.Labels.continueDoc")}
        </When>
      </h1>
      <p className="sub">
        <When test=".Preview" otherwise={t("WelcomeInfo")}>
          {t("DemoNote")}
        </When>
      </p>
      {slot("notices")}
      {form("signin")}
    </>
  );
}
function Home() {
  return (
    <When
      test=".User"
      otherwise={
        <>
          <h1>{t("Login")}</h1>
          <p className="sub">{t("Approval")}</p>
          <div className="form-actions">
            <a className="btn btn-primary btn-block" href="/entrar">
              {t("Login")}
              {ic("right")}
            </a>
            <a className="btn btn-ghost btn-block" href="/registro">
              {t("Signup")}
            </a>
          </div>
        </>
      }
    >
      <When test=".DemoTool" otherwise={<Tools />}>
        <div className="paper interstitial">
          <div className="entry-label">
            {g('template "badge" (.T.App .DemoTool)')}
            <Demo />
          </div>
          <h1>{g(".DemoTool")}</h1>
          <p className="sub">{t("ReturnDemo")}</p>
          <a className="btn btn-primary btn-block" href="/">
            {t("DemoDone")}
          </a>
        </div>
      </When>
    </When>
  );
}
function Stages() {
  return (
    <ol className="review-stages" aria-label={t("Requests")}>
      <li className="done"><span>{ic("check")}</span>{t("Received")}</li>
      <li aria-current="step"><span>{ic("clock")}</span>{t("Reviewing")}</li>
      <li><span>{ic("keyhole")}</span>{t("Decision")}</li>
    </ol>
  );
}
function Access() {
  const title = (key: string) => <h1 id="access-title" aria-labelledby="access-title service-name">{t(key)}</h1>;
  return (
    <section className="paper interstitial access-card">
      <div className="entry-label">
        <div className="service-id">
          {g('template "badge" (.T.App .Grupo.Titulo)')}
          <strong id="service-name">{g(".Grupo.Titulo")}</strong>
        </div>
        <Demo />
      </div>
      <p className="signed-as">{g(".User.Email")}</p>
      {g("if .Pendiente")}
        {title("PendingTitle")}
        <Stages />
        <p className="sub">{t("PendingInfo")}</p>
        <a className="btn btn-primary btn-block" href={g(".Next")}>{t("CheckStatus")}{ic("right")}</a>
      {g("else if .Grupo.Solicitable")}
        {g('if eq .Estado "rechazada"')}
          {title("Declined")}
          <p className="sub">{t("ReviewAgain")}</p>
        {g('else if eq .Estado "retirada"')}
          {title("Withdrawn")}
          <p className="sub">{t("ReviewAgain")}</p>
        {g('else if eq .Estado "revisar"')}
          {title("NeedsReview")}
          <p className="sub">{t("ReviewAgain")}</p>
        {g("else if .Automatica")}
          {title("EnableTool")}
          <p className="sub">{t("AutomaticInfo")}</p>
        {g("else")}
          {title("NoAccess")}
          <p className="sub">{t("FirstRequest")}</p>
        {g("end")}
        <When test=".Preview" otherwise={
          <form method="post" action={"/solicitar/" + g(".Grupo.Nombre")}>
            {raw('<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="next" value="{{.Next}}">')}
            <button className="btn btn-primary btn-block" type="submit">
              <When test=".Automatica" otherwise={t("Request")}>{t("Enable")}</When>
              {ic("right")}
            </button>
          </form>
        }>
          <a className="btn btn-primary btn-block" href="/solicitud?estado=pendiente">{t("Request")}</a>
        </When>
      {g("else")}
        {title("Invite")}
        <p className="sub">{t("InviteInfo")}</p>
      {g("end")}
      <div className="access-links">
        <a href="/">{t("MyTools")}</a>
        <When test="not .Preview"><a href={"/salir?next="+g(".Next")}>{t("SwitchUser")}</a></When>
      </div>
    </section>
  );
}
function Consent() {
  return (
    <section className="paper interstitial">
      <div className="entry-label">
        <div className="pair-logos">
          {badge("user")}
          {ic("right")}
          {g('template "badge" (.T.App .Client.Name)')}
        </div>
        <Demo />
      </div>
      <h1>
        {t("ContinueTo")} {g(".Client.Name")}
      </h1>
      <p className="sub">
        {g(".User.Email")}
        <br />
        {g(".Client.URI")}
      </p>
      <h2>{t("Sharing")}</h2>
      <ul className="permissions">
        {g("range .Scopes")}
        <li>
          {ic("check")}
          {g(".")}
        </li>
        {g("end")}
      </ul>
      <When test=".Preview" otherwise={form("consent")}>
        <a href={g(".DemoReturn")} className="btn btn-primary btn-block">
          {t("ContinueTo")} {g(".Client.Name")}
          {ic("right")}
        </a>
        <a href="/" className="btn btn-ghost btn-block">
          {t("Cancel")}
        </a>
      </When>
      <When test="not .Preview"><p className="alt"><a href={"/salir?next="+g(".Next")}>{t("SwitchUser")}</a></p></When>
      <p className="fine">
        {t("ConsentHint")} <a href="/cuenta?tab=connected">{t("Connected")}</a>.
      </p>
    </section>
  );
}
// La estructura del panel se genera aquí. Cada vista comparte las mismas
// confirmaciones y paginación. Los formularios se procesan siempre en Go.
function Administration() {
  return (
    <>
      {g("with .Panel")}
      <div id="surface">
        <div className="wrap page" data-screen={g(".Screen")}>
          <When test="and .Err (not .Op)">{slot("error")}</When>
          <When test="and .Notice (not .Op) (not .Resolved)">
            <div className="callout success" role="status">
              {g('template "ico" "check-circle"')}
              <span>{g(".NoticeText")}</span>
              <a className="icon-button" href={g(".Clean")} aria-label={g('.T "close"')}>{g('template "ico" "x"')}</a>
            </div>
          </When>
          {["home","requests","people","profile","tools","activity"].map(screen => (
            <When test={'eq .Screen "' + screen + '"'} key={screen}>
              {slot(screen === "requests" ? "queue" : screen)}
            </When>
          ))}
        </div>
      </div>
      <When test=".Op">{slot("modal")}</When>
      {g("end")}
    </>
  );
}

const layout = target + "layout.html";
const current = readFileSync(layout, "utf8");
const start = current.indexOf('<main id="main">');
const end = current.indexOf("</main>", start);
if (start < 0 || end < 0) throw Error("Falta main");
const condition =
  '{{if or (eq .Pagina "entrar.html" "registro.html" "recuperar.html" "reenviar.html" "factor.html" "correo.html" "registro-password.html" "restablecer.html" "enlace.html" "confirmar-correo.html") (and (eq .Pagina "home.html") (not .User))}}';
writeFileSync(
  layout,
  current.slice(0, start) +
    '<main id="main">\n  ' +
    condition +
    "\n" +
    markup(<Gateway />).trim() +
    '\n  {{else}}{{template "content" .}}{{end}}\n' +
    current.slice(end),
);
writeFileSync(
  target + "admin.html",
  '{{define "content"}}\n{{/* Generada por ui/src/render.tsx y ui/src/forms/admin/. */}}\n' +
    markup(<Administration />).trim() + "\n{{end}}\n" +
    ["common", "art", "home", "requests", "people", "modal"]
      .map(name => readFileSync("src/forms/admin/" + name + ".html", "utf8").trim()).join("\n") + "\n",
);
page("home", <Home />);
page("cuenta", <Preferences />);
page("entrar", <SignIn />);
page("consent", <Consent />);
page("sin-acceso", <Access />);
