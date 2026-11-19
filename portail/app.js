// Portail web de Portunia Gate : connexion, puis serveurs autorisés. Aucune administration ici.
'use strict';

const app = document.getElementById('app');

// Accueil du portail : toujours « /?accueil ». « / » seul, demandé depuis une page du site
// alors qu'une interface web est ouverte, revient à cette interface (voir portal.rs).
if (location.pathname === '/' && !location.search) history.replaceState(null, '', '/?accueil');

// Langue de la page, choisie par la Gate (cookie du sélecteur, sinon langue du navigateur).
const FR = document.documentElement.lang === 'fr';
const T = (en, fr) => (FR ? fr : en);

// Sélecteur de langue : retenu un an dans un cookie lu par la Gate.
function langSwitch() {
  return h('button', {
    class: 'btn lang', type: 'button', lang: FR ? 'en' : 'fr',
    onclick: () => {
      document.cookie = `portunia_gate_langue=${FR ? 'en' : 'fr'}; Path=/; Max-Age=31536000; SameSite=Strict; Secure`;
      location.reload();
    },
  }, FR ? 'English' : 'Français');
}

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) if (c != null && c !== false) el.append(c);
  return el;
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: body ? { 'Content-Type': 'application/json', 'X-Portunia-Gate': 'portail' } : { 'X-Portunia-Gate': 'portail' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.erreur || T('Gate error', 'Erreur de la Gate')), { status: res.status });
  return data;
}

function brand(nom) {
  return h('div', { class: 'brand' }, h('span', { class: 'mark' }, (nom || 'H').slice(0, 1).toUpperCase()), nom);
}

// ---------- Portail fermé ----------

function closed(nom) {
  document.title = `${nom} · ${T('portal closed', 'portail fermé')}`;
  app.replaceChildren(h('div', { class: 'center' }, h('div', { class: 'card', style: 'text-align:center' },
    brand(nom),
    h('h1', {}, T('Portal closed', 'Portail fermé')),
    h('p', { class: 'foot', style: 'font-size:13px' }, T('Browser access is disabled at the moment. Use Portunia, or contact your administrator.', 'L\'accès par le navigateur est désactivé en ce moment. Utilisez Portunia, ou adressez-vous à votre administrateur.')),
    h('p', { class: 'foot' }, langSwitch()))));
}

/** Serveurs web (interface d'administration) relayés par la Gate. */
const WEB = ['http', 'https'];

// ---------- Connexion ----------

let turnstileToken = '';

function loadTurnstile(siteKey, slot) {
  window.onTurnstileReady = () => {
    window.turnstile.render(slot, {
      sitekey: siteKey,
      callback: (t) => { turnstileToken = t; },
      'expired-callback': () => { turnstileToken = ''; },
    });
  };
  document.head.append(h('script', { src: 'https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onTurnstileReady&render=explicit', async: true, defer: true }));
}

function loginForm(state) {
  document.title = `${state.nom} · ${T('sign in', 'connexion')}`;
  const login = h('input', { id: 'login', autocomplete: 'username', required: true, spellcheck: 'false', autocapitalize: 'off' });
  const pass = h('input', { id: 'pass', type: 'password', autocomplete: 'current-password', required: true });
  // Pas obligatoire ici : un compte peut en être dispensé, la Gate décide.
  const code = h('input', { id: 'code', class: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', pattern: '[0-9 ]*' });
  const error = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, T('Sign in', 'Se connecter'));
  const slot = h('div');
  const form = h('form', { class: 'card', novalidate: true },
    brand(state.nom),
    h('h1', {}, T('Sign in', 'Se connecter')),
    state.banniere ? h('p', { class: 'legal' }, state.banniere.trim()) : null,
    h('label', {}, T('Login', 'Identifiant'), login),
    h('label', {}, T('Password', 'Mot de passe'), pass),
    h('label', {}, state.code_facultatif ? T('Authenticator app code (if your account requires one)', 'Code de l\'application d\'authentification (si votre compte en demande un)') : T('Authenticator app code', 'Code de l\'application d\'authentification'), code),
    slot, error, submit,
    h('p', { class: 'foot' }, T('First sign-in or lost code: contact your administrator.', 'Première connexion ou code perdu : adressez-vous à votre administrateur.')),
    h('p', { class: 'foot' }, langSwitch()));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    error.textContent = '';
    if (!login.value.trim() || !pass.value) { error.textContent = T('Fill in your login and password.', 'Remplissez l\'identifiant et le mot de passe.'); return; }
    if (state.turnstile && !turnstileToken) { error.textContent = T('Wait for the anti-bot check.', 'Patientez pendant la vérification anti-robots.'); return; }
    submit.disabled = true;
    try {
      const r = await api('POST', '/api/connexion', { login: login.value.trim(), mot_de_passe: pass.value, code: code.value.replace(/\s/g, ''), turnstile: turnstileToken });
      // Application Android Portunia Gate : elle peut proposer d'enrôler ce téléphone, avec le
      // jeton remis par cette connexion seulement (Gate 0.49 ; absent sans code).
      if (r && r.enrolement) {
        try { window.PortuniaGateApp?.connecteAvec(r.enrolement); } catch { /* application ancienne */ }
      }
      start();
    } catch (err) {
      error.textContent = err.message;
      code.value = '';
      if (window.turnstile) { window.turnstile.reset(); turnstileToken = ''; }
    } finally {
      submit.disabled = false;
    }
  });
  app.replaceChildren(h('div', { class: 'center' }, form));
  if (state.turnstile) loadTurnstile(state.turnstile, slot);
  login.focus();
}

// ---------- Serveurs ----------

const MODES = { coffre: T('Vault', 'Coffre'), enregistre: T('Recorded', 'Enregistré'), rebond: T('Jump', 'Rebond') };
let countdown = 0;

function remaining(iso) {
  const ms = Date.parse(iso) - Date.now();
  if (ms <= 0) return T('expired', 'expirée');
  const min = Math.max(1, Math.floor(ms / 60000));
  return min >= 60 ? `${Math.floor(min / 60)} h ${String(min % 60).padStart(2, '0')}` : `${min} min`;
}

// Client RDP ordinaire (mstsc, Windows App, Remmina) sans Portunia : quoi taper, mot de passe RDP.
function nativePanel(info) {
  const when = (iso) => new Date(iso).toLocaleString(document.documentElement.lang);
  const state = h('p', { class: 'native-hint' });
  const shown = h('div', { class: 'native-pw', hidden: true });
  const remove = h('button', { class: 'btn', type: 'button' }, T('Remove', 'Retirer'));
  const create = h('button', { class: 'btn primary', type: 'button' });
  const paint = () => {
    state.textContent = info.mot_de_passe
      ? T(`RDP password created on ${when(info.mot_de_passe)}.`, `Mot de passe RDP créé le ${when(info.mot_de_passe)}.`)
      : T('You have no RDP password yet.', 'Vous n\'avez pas encore de mot de passe RDP.');
    create.textContent = info.mot_de_passe ? T('New password', 'Nouveau mot de passe') : T('Create my RDP password', 'Créer mon mot de passe RDP');
    remove.hidden = !info.mot_de_passe;
  };
  // Créer un mot de passe RDP : mot de passe et code redemandés (Gate 0.49).
  const ask = h('form', { class: 'native-confirm', hidden: true });
  const askPass = h('input', { type: 'password', autocomplete: 'current-password', placeholder: T('Your password', 'Votre mot de passe'), 'aria-label': T('Your password', 'Votre mot de passe') });
  const askCode = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', placeholder: T('Code', 'Code'), 'aria-label': T('Code', 'Code') });
  const askError = h('p', { class: 'error', role: 'alert' });
  ask.append(
    h('p', { class: 'native-hint' }, T('Confirm with your password and code.', 'Confirmez avec votre mot de passe et votre code.')),
    askPass, askCode,
    h('button', { class: 'btn primary', type: 'submit' }, T('Confirm', 'Confirmer')),
    h('button', { class: 'btn', type: 'button', onclick: () => { ask.hidden = true; } }, T('Cancel', 'Annuler')),
    askError);
  create.onclick = () => {
    if (info.mot_de_passe && !confirm(T('The current RDP password will stop working. Continue?', 'Le mot de passe RDP actuel ne marchera plus. Continuer ?'))) return;
    askError.textContent = '';
    askPass.value = '';
    askCode.value = '';
    ask.hidden = false;
    askPass.focus();
  };
  ask.onsubmit = async (e) => {
    e.preventDefault();
    create.disabled = true;
    try {
      const r = await api('POST', '/api/rdp-natif/mot-de-passe', { mot_de_passe: askPass.value, code: askCode.value.replace(/\s/g, '') });
      ask.hidden = true;
      askPass.value = '';
      info.mot_de_passe = new Date().toISOString();
      const code = h('code', {}, r.mot_de_passe);
      const copy = h('button', { class: 'btn', type: 'button', onclick: () => navigator.clipboard?.writeText(r.mot_de_passe).then(() => { copy.textContent = T('Copied', 'Copié'); }, () => {}) }, T('Copy', 'Copier'));
      shown.replaceChildren(code, copy, h('span', { class: 'native-hint' }, T('Shown only once: save it in the RDP client or a password manager.', 'Affiché une seule fois : enregistrez-le dans le client RDP ou un gestionnaire de mots de passe.')));
      shown.hidden = false;
    } catch (err) {
      askError.textContent = err.message;
      askCode.value = '';
    }
    create.disabled = false;
    paint();
  };
  remove.onclick = async () => {
    if (!confirm(T('Remove your RDP password? You will no longer be able to connect with an RDP client this way.', 'Retirer votre mot de passe RDP ? Vous ne pourrez plus vous connecter ainsi avec un client RDP.'))) return;
    try {
      await api('DELETE', '/api/rdp-natif/mot-de-passe');
      info.mot_de_passe = null;
      shown.hidden = true;
    } catch (err) {
      alert(err.message);
    }
    paint();
  };
  paint();
  const user = (srv) => `${info.login}%${srv}${info.code ? T('%code', '%code') : ''}`;
  // Raccourci .rdp : adresse et utilisateur déjà remplis ; le mot de passe reste demandé.
  const shortcut = (srv) => {
    const text = [`full address:s:${info.adresse}`, `username:s:${info.login}%${srv}`, 'prompt for credentials:i:1', 'enablecredsspsupport:i:1', 'authentication level:i:2', ''].join('\r\n');
    const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/x-rdp' })), download: `${srv}.rdp` });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  return h('details', { class: 'native' },
    h('summary', {}, T('Connect with mstsc or Windows App (without Portunia)', 'Se connecter avec mstsc ou Windows App (sans Portunia)')),
    h('div', { class: 'native-body' },
      h('p', {}, T('In the Remote Desktop client, type:', 'Dans le client Bureau à distance, tapez :')),
      h('ul', {},
        h('li', {}, T('Computer: ', 'Ordinateur : '), h('code', {}, info.adresse)),
        h('li', {}, T('User: ', 'Utilisateur : '), h('code', {}, user(T('server', 'serveur')))),
        h('li', {}, T('Password: your RDP password (below)', 'Mot de passe : votre mot de passe RDP (ci-dessous)'))),
      info.code ? h('p', { class: 'native-hint' }, T('Add the 6-digit code of your authentication app after a second %: julien%srv-ad-01%123456.', 'Ajoutez le code à 6 chiffres de votre application d\'authentification après un second % : julien%srv-ad-01%123456.')) : null,
      h('div', { class: 'native-list' }, ...info.serveurs.map((srv) => h('div', { class: 'native-row' },
        h('b', {}, srv), h('code', {}, user(srv)),
        h('button', { class: 'btn', type: 'button', title: T('Shortcut for mstsc with the address and user filled in', 'Raccourci pour mstsc, adresse et utilisateur remplis'), onclick: () => shortcut(srv) }, '.rdp')))),
      h('div', { class: 'native-actions' }, create, remove),
      ask,
      state, shown));
}

// Serveurs sur approbation (Gate 0.38) : demande avec motif, état de la demande.
function approvalPanel(info, reload) {
  const when = (iso) => new Date(iso).toLocaleString(document.documentElement.lang, { dateStyle: 'short', timeStyle: 'short' });
  const status = { attente: T('waiting for an approver', 'en attente d\'un approbateur'), accordee: T('granted', 'accordé'), refusee: T('refused', 'refusé'), annulee: T('cancelled', 'annulé'), expiree: T('expired', 'expiré') };
  const rows = info.a_demander.map((s) => {
    if (s.demande) {
      const cancel = h('button', { class: 'btn', type: 'button', onclick: async () => {
        try { await api('POST', `/api/approbations/${s.demande.id}/annuler`); reload(); } catch (e) { alert(e.message); }
      } }, T('Cancel', 'Annuler'));
      return h('div', { class: 'appr-row' }, h('b', {}, s.serveur), h('span', { class: 'appr-state' }, T(`Asked ${when(s.demande.demande)}: `, `Demandé le ${when(s.demande.demande)} : `), status.attente), cancel);
    }
    const reason = h('input', { class: 'input', placeholder: T('Reason (required)', 'Motif (obligatoire)'), maxlength: '500' });
    const ticket = h('input', { class: 'input appr-ticket', placeholder: T('Ticket (optional)', 'Ticket (facultatif)'), maxlength: '100' });
    const send = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      if (!reason.value.trim()) { reason.focus(); return; }
      send.disabled = true;
      try { await api('POST', '/api/approbations', { serveur: s.serveur, motif: reason.value, ticket: ticket.value }); reload(); }
      catch (e) { alert(e.message); send.disabled = false; }
    } }, T('Ask for access', 'Demander l\'accès'));
    return h('div', { class: 'appr-row' }, h('b', {}, s.serveur), s.description ? h('span', { class: 'native-hint' }, s.description) : null, reason, ticket, send);
  });
  const recent = info.mes_demandes.filter((r) => r.etat !== 'attente').slice(0, 5).map((r) =>
    h('div', { class: 'native-hint' }, `${r.serveur} · ${status[r.etat] ?? r.etat}${r.decide_par ? T(` by ${r.decide_par}`, ` par ${r.decide_par}`) : ''}${r.jusqua && r.etat === 'accordee' ? T(` until ${when(r.jusqua)}`, ` jusqu'au ${when(r.jusqua)}`) : ''}${r.commentaire ? ` — ${r.commentaire}` : ''}`));
  // Approbateur (Gate 0.51) : demandes à accorder ou refuser, depuis le portail ou le téléphone.
  const durations = [[30, T('30 min', '30 min')], [60, T('1 hour', '1 heure')], [240, T('4 hours', '4 heures')], [480, T('8 hours', '8 heures')], [1440, T('1 day', '1 jour')]];
  const decide = (info.a_traiter || []).map((r) => {
    const length = h('select', { class: 'input appr-duree', 'aria-label': T('Duration', 'Durée') }, ...durations.map(([m, label]) => h('option', { value: String(m), selected: m === 60 }, label)));
    const note = h('input', { class: 'input', placeholder: T('Comment (optional)', 'Commentaire (facultatif)'), maxlength: '500' });
    const answer = async (grant) => {
      try { await api('POST', `/api/approbations/${r.id}/decision`, { accorder: grant, minutes: Number(length.value), commentaire: note.value }); reload(); }
      catch (e) { alert(e.message); }
    };
    return h('div', { class: 'appr-row appr-decide' },
      h('b', {}, `${r.compte} → ${r.serveur}`),
      h('span', { class: 'native-hint' }, `${when(r.demande)} · ${r.motif}${r.ticket ? ` · ${r.ticket}` : ''}`),
      length, note,
      h('button', { class: 'btn primary', type: 'button', onclick: () => answer(true) }, T('Grant', 'Accorder')),
      h('button', { class: 'btn', type: 'button', onclick: () => answer(false) }, T('Refuse', 'Refuser')));
  });
  const decidePanel = decide.length ? [h('h3', { class: 'appr-title', id: 'approbations' }, T(`To decide (${decide.length})`, `À décider (${decide.length})`)), ...decide] : [];
  return h('details', { class: 'native', open: true },
    h('summary', {}, T('Servers on approval', 'Serveurs sur approbation')),
    h('div', { class: 'native-body' },
      ...decidePanel,
      rows.length ? h('p', { class: 'native-hint' }, T('An approver must grant access, for a duration, before you can open these servers.', 'Un approbateur doit accorder l\'accès, pour une durée, avant que vous puissiez ouvrir ces serveurs.')) : null,
      ...rows, ...recent));
}

// ---------- Espace de travail (Gate 0.58) ----------
//
// Tout dans la même fenêtre : un serveur s'ouvre dans un onglet de cette page (cadre de la même
// origine) ; changer d'onglet ne coupe pas la session. Les interfaces web relayées s'ouvrent à
// part (A1 : dans un cadre, une page relayée atteindrait les autres sessions ouvertes).

const SAVED = 'portunia-gate-espace';
const pageOf = (s) => `/${s.protocole === 'rdp' ? 'bureau' : s.protocole === 'sortie' ? 'navigateur' : WEB.includes(s.protocole) ? 'web' : 'session'}/${encodeURIComponent(s.nom)}`;
// Application Android sans l'écran gardé allumé pour l'espace (avant Portunia 0.96.1) : pages entières.
const wholePages = () => !!window.PortuniaGateApp && typeof window.PortuniaGateApp.ecran !== 'function';
const workspace = { tabs: [], active: 'accueil', previous: null, split: false, wake: null };

function saveTabs() {
  try { sessionStorage.setItem(SAVED, JSON.stringify({ tabs: workspace.tabs.map((t) => t.nom), active: workspace.active })); } catch { /* stockage refusé */ }
}
function savedTabs() {
  try { return JSON.parse(sessionStorage.getItem(SAVED) || 'null'); } catch { return null; }
}
function forgetTabs() {
  for (const t of workspace.tabs) t.frame?.remove();
  workspace.tabs = [];
  workspace.active = 'accueil';
  try { sessionStorage.removeItem(SAVED); } catch { /* stockage refusé */ }
}

// Écran gardé allumé tant qu'une session est ouverte (navigateur, ou application Android).
function keepAwake() {
  const on = workspace.tabs.length > 0;
  try { window.PortuniaGateApp?.ecran?.(on); } catch { /* application ancienne */ }
  if (on && !workspace.wake && navigator.wakeLock && document.visibilityState === 'visible') {
    navigator.wakeLock.request('screen').then((l) => { workspace.wake = l; l.addEventListener('release', () => { workspace.wake = null; }); }).catch(() => {});
  } else if (!on && workspace.wake) {
    workspace.wake.release().catch(() => {});
    workspace.wake = null;
  }
}
document.addEventListener('visibilitychange', keepAwake);

// Messages des pages de session (espace.js) : « fermer » ferme leur onglet, « accueil » y revient.
window.addEventListener('message', (e) => {
  if (e.origin !== location.origin || !e.data || typeof e.data.espace !== 'string') return;
  const tab = workspace.tabs.find((t) => t.frame && t.frame.contentWindow === e.source);
  if (!tab) return;
  if (e.data.espace === 'fermer') workspace.close(tab.nom);
  else if (e.data.espace === 'accueil') workspace.show('accueil');
});

async function home(state) {
  let data;
  try {
    data = await api('GET', '/api/serveurs');
  } catch (err) {
    if (err.status === 401) return start();
    app.replaceChildren(h('p', { class: 'loading' }, err.message));
    return;
  }
  document.title = `${state.nom} · ${T('my servers', 'mes serveurs')}`;
  const sessionText = () => `${T('Session: ', 'Session : ')}${remaining(data.expire)}`;
  const timer = h('span', { class: 'timer', title: T('Automatic sign-out', 'Déconnexion automatique') }, sessionText());
  clearInterval(countdown);
  countdown = setInterval(() => {
    timer.textContent = sessionText();
    if (Date.parse(data.expire) <= Date.now()) { forgetTabs(); start(); }
  }, 30000);
  const logout = h('button', { class: 'btn', type: 'button', onclick: async () => {
    if (workspace.tabs.length && !confirm(T('Sign out and close the open sessions?', 'Se déconnecter et fermer les sessions ouvertes ?'))) return;
    forgetTabs();
    await api('POST', '/api/deconnexion').catch(() => {});
    start();
  } }, T('Sign out', 'Se déconnecter'));

  const byName = new Map(data.serveurs.map((s) => [s.nom, s]));
  const strip = h('div', { class: 'onglets', role: 'tablist', 'aria-label': T('Open tabs', 'Onglets ouverts') });
  const panes = h('div', { class: 'panneaux' });
  const rail = h('nav', { class: 'rail-liste', 'aria-label': T('Servers', 'Serveurs') });
  const homeTab = h('button', { class: 'onglet-btn', type: 'button', role: 'tab', onclick: () => workspace.show('accueil') },
    h('span', { 'aria-hidden': 'true' }, '⌂'), T('Home', 'Accueil'));
  const splitBtn = h('button', { class: 'btn cote-btn', type: 'button', title: T('Show two sessions side by side', 'Afficher deux sessions côte à côte'), onclick: () => {
    workspace.split = !workspace.split;
    if (workspace.active === 'accueil' && workspace.tabs.length) workspace.active = workspace.tabs[0].nom;
    workspace.render();
  } }, T('Side by side', 'Côte à côte'));

  // Page d'accueil de l'espace : cartes des serveurs, demandes d'accès, RDP natif.
  const search = h('input', { type: 'search', placeholder: T('Search for a server', 'Rechercher un serveur'), 'aria-label': T('Search for a server', 'Rechercher un serveur') });
  const grid = h('div', { class: 'grid' });
  const count = h('span', { class: 'who' });
  const railSearch = h('input', { type: 'search', placeholder: T('Search', 'Rechercher'), 'aria-label': T('Search for a server', 'Rechercher un serveur') });
  const description = (s) => (!s.indisponible ? null : s.indisponible)
    ?? (s.description ? s.description
    : WEB.includes(s.protocole) ? T('Web interface in a separate tab, through the Gate; pages visited are logged', 'Interface web dans un onglet à part, par la Gate ; pages visitées journalisées')
    : s.protocole === 'sortie' ? T('Browse the Internet from the Gate; sites visited are logged', 'Naviguer sur Internet depuis la Gate ; sites visités journalisés')
    : s.protocole === 'rdp' && s.mode === 'coffre' ? T('Remote Desktop; signed in by the Gate', 'Bureau à distance ; session ouverte par la Gate')
    : s.protocole === 'rdp' && s.mode === 'rebond' ? T('Remote Desktop, not recorded; Windows credentials asked', 'Bureau à distance, non enregistré ; identifiants Windows demandés')
    : s.protocole === 'rdp' ? T('Remote Desktop; Windows credentials asked', 'Bureau à distance ; identifiants Windows demandés')
    : s.mode === 'enregistre' ? T('Your credentials will be asked in the terminal', 'Vos identifiants seront demandés dans le terminal') : T('Terminal', 'Terminal'));
  const matches = (s, q) => !q || s.nom.toLowerCase().includes(q) || s.dossier.toLowerCase().includes(q) || (s.description || '').toLowerCase().includes(q);
  const folders = (list) => [...new Set(list.map((s) => s.dossier))].sort((a, b) => a.localeCompare(b));
  const renderGrid = () => {
    const q = search.value.trim().toLowerCase();
    const list = data.serveurs.filter((s) => matches(s, q));
    grid.replaceChildren();
    for (const f of folders(list)) {
      if (f) grid.append(h('div', { class: 'fold' }, f));
      for (const s of list.filter((x) => x.dossier === f)) {
        grid.append(h('button', {
          class: 'srv', type: 'button', disabled: !!s.indisponible, title: s.indisponible || (WEB.includes(s.protocole) ? T(`Open ${s.nom} in a new tab`, `Ouvrir ${s.nom} dans un nouvel onglet`) : T(`Open ${s.nom}`, `Ouvrir ${s.nom}`)),
          onclick: () => workspace.open(s),
        },
          h('b', {}, s.nom),
          h('span', { class: 'tags' }, h('span', { class: `tag ${s.protocole}` }, s.protocole.toUpperCase()), h('span', { class: `tag${s.mode === 'rebond' ? ' plain' : ''}` }, MODES[s.mode] || s.mode)),
          h('small', {}, description(s))));
      }
    }
    if (!list.length) grid.append(h('p', { class: 'empty' }, q ? T('No matching server.', 'Aucun serveur ne correspond.') : T('No server is allowed for you at the moment.', 'Aucun serveur ne vous est autorisé en ce moment.')));
    count.textContent = T(`${data.serveurs.length} server(s) allowed at the moment`, `${data.serveurs.length} serveur(s) autorisé(s) en ce moment`);
  };
  const renderRail = () => {
    const q = railSearch.value.trim().toLowerCase();
    const list = data.serveurs.filter((s) => matches(s, q));
    rail.replaceChildren();
    for (const f of folders(list)) {
      if (f) rail.append(h('div', { class: 'rail-dossier' }, f));
      for (const s of list.filter((x) => x.dossier === f)) {
        const open = workspace.tabs.some((t) => t.nom === s.nom);
        rail.append(h('button', {
          class: `rail-srv${workspace.active === s.nom ? ' on' : ''}`, type: 'button', disabled: !!s.indisponible, title: s.indisponible || description(s),
          onclick: () => workspace.open(s),
        }, h('span', { class: `tag ${s.protocole}` }, s.protocole.toUpperCase()), h('span', { class: 'rail-nom' }, s.nom),
          WEB.includes(s.protocole) ? h('span', { class: 'rail-apart', title: T('Opens in a separate tab', 'S\'ouvre dans un onglet à part'), 'aria-hidden': 'true' }, '↗') : null,
          open ? h('span', { class: 'point', title: T('Open session', 'Session ouverte') }) : null));
      }
    }
  };
  search.addEventListener('input', renderGrid);
  railSearch.addEventListener('input', renderRail);
  renderGrid();

  workspace.open = (s) => {
    if (s.indisponible) return;
    const url = pageOf(s);
    if (WEB.includes(s.protocole)) { window.open(url, '_blank', 'noopener'); return; }
    if (wholePages()) { location.href = url; return; }
    if (!workspace.tabs.some((t) => t.nom === s.nom)) workspace.tabs.push({ nom: s.nom, protocole: s.protocole, url, frame: null });
    workspace.show(s.nom);
  };
  workspace.show = (nom) => {
    if (nom !== workspace.active) workspace.previous = workspace.active;
    workspace.active = nom;
    workspace.render();
    const tab = workspace.tabs.find((t) => t.nom === nom);
    if (tab?.frame) setTimeout(() => { try { tab.frame.contentWindow.focus(); } catch { /* cadre en chargement */ } });
  };
  workspace.close = (nom) => {
    const i = workspace.tabs.findIndex((t) => t.nom === nom);
    if (i < 0) return;
    workspace.tabs[i].frame?.remove();
    workspace.tabs.splice(i, 1);
    if (workspace.active === nom) {
      const prev = workspace.tabs.find((t) => t.nom === workspace.previous);
      workspace.active = prev ? prev.nom : (workspace.tabs[Math.min(i, workspace.tabs.length - 1)]?.nom || 'accueil');
    }
    workspace.render();
  };
  workspace.detach = (nom) => {
    const tab = workspace.tabs.find((t) => t.nom === nom);
    if (!tab) return;
    workspace.close(nom);
    window.open(tab.url, '_blank', 'noopener');
  };
  // Cadre créé à la première vue de l'onglet (onglets repris après un rechargement : à la demande).
  const frameOf = (tab) => {
    if (!tab.frame) {
      tab.frame = h('iframe', { class: 'panneau', src: tab.url, title: tab.nom, allow: 'fullscreen; clipboard-read; clipboard-write; autoplay' });
      tab.frame.allowFullscreen = true;
      panes.append(tab.frame);
    }
    return tab.frame;
  };
  workspace.render = () => {
    const active = workspace.tabs.find((t) => t.nom === workspace.active);
    if (!active) workspace.active = 'accueil';
    const other = workspace.split && active ? (workspace.tabs.find((t) => t.nom === workspace.previous && t !== active) || workspace.tabs.filter((t) => t !== active).at(-1)) : null;
    homeTab.setAttribute('aria-selected', String(workspace.active === 'accueil'));
    strip.replaceChildren(h('div', { class: `onglet${workspace.active === 'accueil' ? ' on' : ''}` }, homeTab),
      ...workspace.tabs.map((t) => h('div', { class: `onglet${t === active ? ' on' : ''}${t === other ? ' second' : ''}` },
        h('button', { class: 'onglet-btn', type: 'button', role: 'tab', 'aria-selected': String(t === active), title: t.nom, onclick: () => workspace.show(t.nom) },
          h('span', { class: `tag ${t.protocole}` }, t.protocole.toUpperCase()), h('span', { class: 'onglet-nom' }, t.nom)),
        h('button', { class: 'onglet-action', type: 'button', title: T('Open in a separate tab', 'Ouvrir dans un onglet à part'), 'aria-label': T(`Open ${t.nom} in a separate tab`, `Ouvrir ${t.nom} dans un onglet à part`), onclick: () => workspace.detach(t.nom) }, '↗'),
        h('button', { class: 'onglet-action', type: 'button', title: T('Close', 'Fermer'), 'aria-label': T(`Close ${t.nom}`, `Fermer ${t.nom}`), onclick: () => workspace.close(t.nom) }, '×'))),
      h('span', { class: 'grow' }), ...(workspace.tabs.length > 1 ? [splitBtn] : []));
    splitBtn.classList.toggle('on', workspace.split);
    const sideBySide = !!other;
    panes.classList.toggle('cote', sideBySide);
    homePane.classList.toggle('on', workspace.active === 'accueil');
    for (const t of workspace.tabs) {
      if (t === active || t === other) frameOf(t);
      t.frame?.classList.toggle('on', t === active);
      t.frame?.classList.toggle('second', t === other);
    }
    renderRail();
    saveTabs();
    keepAwake();
  };

  const native = await api('GET', '/api/rdp-natif').catch(() => null);
  const approvals = await api('GET', '/api/approbations').catch(() => null);
  // Application Android (Portunia 0.94) : un approbateur est prévenu des nouvelles demandes.
  if (approvals?.approbateur) {
    try { window.PortuniaGateApp?.approbateur((approvals.a_traiter || []).length); } catch { /* application ancienne */ }
  }
  const waiting = (approvals?.a_traiter || []).length;
  // Demandes d'accès : seul ce panneau est rechargé (les sessions ouvertes restent).
  let approvalSlot = approvals?.a_demander?.length || waiting ? approvalPanel(approvals, () => refreshApprovals()) : h('div');
  const refreshApprovals = async () => {
    const a = await api('GET', '/api/approbations').catch(() => null);
    const next = a?.a_demander?.length || a?.a_traiter?.length ? approvalPanel(a, () => refreshApprovals()) : h('div');
    approvalSlot.replaceWith(next);
    approvalSlot = next;
  };
  const homePane = h('section', { class: 'panneau accueil' }, h('div', { class: 'home' },
    h('div', { style: 'display:flex;gap:12px;flex-wrap:wrap;align-items:center' }, search, count),
    workspace.tabs.length ? null : h('p', { class: 'empty' }, T('A server opens in a tab of this page; your sessions stay connected when you switch tabs.', 'Un serveur s\'ouvre dans un onglet de cette page ; vos sessions restent connectées quand vous changez d\'onglet.')),
    grid,
    approvalSlot,
    native?.actif && native.serveurs.length ? nativePanel(native) : null));
  panes.append(homePane);
  const railFoot = h('div', { class: 'rail-pied' },
    approvals?.a_demander?.length || waiting ? h('button', { class: 'rail-srv', type: 'button', onclick: () => { workspace.show('accueil'); setTimeout(() => document.getElementById('approbations')?.scrollIntoView({ block: 'start' })); } },
      h('span', { class: 'rail-nom' }, T('Access requests', 'Demandes d\'accès')), waiting ? h('span', { class: 'compte' }, String(waiting)) : null) : null);

  app.replaceChildren(
    h('header', { class: 'top' }, brand(state.nom), h('span', { class: 'grow' }), timer, h('span', { class: 'who' }, data.login), langSwitch(), logout),
    h('div', { class: 'espace' },
      h('aside', { class: 'rail' }, railSearch, rail, railFoot),
      h('div', { class: 'zone' }, strip, panes)));

  // Onglets de cette fenêtre repris après un rechargement : serveurs encore autorisés seulement ;
  // seul l'onglet affiché se reconnecte tout de suite.
  const saved = savedTabs();
  workspace.tabs = [];
  if (saved && !wholePages()) {
    for (const nom of saved.tabs || []) {
      const s = byName.get(nom);
      if (s && !s.indisponible && !WEB.includes(s.protocole)) workspace.tabs.push({ nom, protocole: s.protocole, url: pageOf(s), frame: null });
    }
    workspace.active = workspace.tabs.some((t) => t.nom === saved.active) ? saved.active : 'accueil';
  } else {
    workspace.active = 'accueil';
  }
  workspace.render();
  if (location.search.includes('approbations')) { workspace.show('accueil'); document.getElementById('approbations')?.scrollIntoView({ block: 'start' }); }
}

// ---------- Démarrage ----------

async function start() {
  clearInterval(countdown);
  let state;
  try {
    state = await api('GET', '/api/etat');
  } catch (err) {
    app.replaceChildren(h('p', { class: 'loading' }, T(`Gate unreachable: ${err.message}`, `Gate injoignable : ${err.message}`)));
    return;
  }
  if (!state.actif) return closed(state.nom);
  if (!state.connecte) return loginForm(state);
  return home(state);
}

start();
