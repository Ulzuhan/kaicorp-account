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
            {["back", "middle", "front"].map((layer) => (
              <img
                key={layer}
                src={"/static/studio/k-" + layer + "-v1.webp?v=" + g(".AssetVersion")}
                alt=""
                loading="lazy"
                decoding="sync"
              />
            ))}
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
                <a className="product tile" data-app={g("$.T.App .Titulo")} href={g(".SSOURL")}>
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
          <When test="not .Concedidas">
            <div className="first-use">
              {ic("grid")}
              {t("Empty")}
            </div>
          </When>
        </section>
        <When test="and .Herramientas (gt (len .Herramientas) .Concedidas)">
          <section className="available">
            <h2>{t("Available")}</h2>
            <p>{t("Approval")}</p>
            <div>
              {g("range .Herramientas")}
              <When test="not .Miembro">
                <div className="offer">
                  {icon}
                  <ToolTitle />
                  {g("if .Pendiente")}
                  <span className="pending">
                    {ic("clock")}
                    {t("Waiting")}
                  </span>
                  {g("else if not .Solicitable")}
                  <span className="pending">
                    {ic("lock")}
                    {t("Invite")}
                  </span>
                  {g("else if $.Preview")}
                  <a className="btn btn-ghost btn-sm" href={"/?add=" + g(".Nombre")}>
                    {ic("plus")}
                    {t("Add")}
                  </a>
                  {g("else")}
                  <form method="post" action={"/solicitar/" + g(".Nombre")}>
                    {raw('<input type="hidden" name="_csrf" value="{{$.CSRF}}">')}
                    <button className="btn btn-ghost btn-sm" type="submit">
                      {ic("plus")}
                      {t("Request")}
                    </button>
                  </form>
                  {g("end")}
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
            {t("GrantInfo")} <a href={g(".Web") + "/privacy/"}>{t("PrivacyInfo")} →</a>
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
function Access() {
  return (
    <section className="paper interstitial">
      <div className="entry-label">
        {g('template "badge" (.T.App .Grupo.Titulo)')}
        <Demo />
      </div>
      <h1>{g(".Grupo.Titulo")}</h1>
      {g("if .Pendiente")}
      <h2>{t("PendingTitle")}</h2>
      <p className="sub">{t("PendingInfo")}</p>
      {g("else if .Grupo.Solicitable")}
      <h2>{t("NoAccess")}</h2>
      <p className="sub">{t("Approval")}</p>
      <When
        test=".Preview"
        otherwise={
          <form method="post" action={"/solicitar/" + g(".Grupo.Nombre")}>
            {raw(
              '<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="next" value="{{.Next}}">',
            )}
            <button className="btn btn-primary btn-block" type="submit">
              {t("Request")}
            </button>
          </form>
        }
      >
        <a className="btn btn-primary btn-block" href="/solicitud?estado=pendiente">
          {t("Request")}
        </a>
      </When>
      {g("else")}
      <h2>{t("Invite")}</h2>
      <p className="sub">{t("InviteInfo")}</p>
      {g("end")}
      <a className="btn btn-ghost btn-block" href="/">
        {t("MyTools")}
      </a>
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
      <p className="fine">
        {t("ConsentHint")} <a href="/cuenta?tab=connected">{t("Connected")}</a>.
      </p>
    </section>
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
page("home", <Home />);
page("cuenta", <Preferences />);
page("entrar", <SignIn />);
page("consent", <Consent />);
page("sin-acceso", <Access />);
