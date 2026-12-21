'use strict';
/* Rehab & Heal offline test. Proves one thing: forms filled in without internet are not lost.
   - Unfinished answers are saved after every change, encrypted with a key kept on this device.
   - Finished forms are sealed with a public key. Reading them needs the private key, which the PIN unlocks.
   - Nothing is sent anywhere. The page's security policy blocks connections to other sites. */

const VERSION = '1';
const app = document.getElementById('app');
const enc = new TextEncoder();
const dec = new TextDecoder();
const LOCK_AFTER = 3 * 60 * 1000;

let db;
let privateKey = null;   // only in memory, only while the staff area is unlocked
let draft = null;
let screen = '';
let lastTouch = Date.now();

/* ---------- small helpers ---------- */
function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') node.className = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else if (k in node && k !== 'list') node[k] = v;
    else node.setAttribute(k, v);
  }
  node.append(...kids.filter((x) => x !== null && x !== undefined));
  return node;
}
function show(name, ...nodes) {
  screen = name;
  app.replaceChildren(...nodes);
  window.scrollTo(0, 0);
}
const when = (t) => new Date(t).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/* ---------- storage on this device ---------- */
function openDb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('rh-offline-test', 1);
    r.onupgradeneeded = () => {
      r.result.createObjectStore('meta');
      r.result.createObjectStore('draft');
      r.result.createObjectStore('records', { keyPath: 'id' });
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
// Resolves only when the device confirms the whole change is stored.
function write(stores, fn) {
  return new Promise((resolve, reject) => {
    let tx;
    try { tx = db.transaction(stores, 'readwrite', { durability: 'strict' }); }
    catch (e) { tx = db.transaction(stores, 'readwrite'); }
    tx.oncomplete = () => resolve();
    tx.onerror = tx.onabort = () => reject(tx.error || new Error('Storage failed'));
    fn((s) => tx.objectStore(s));
  });
}
function read(store, method, ...args) {
  return new Promise((resolve, reject) => {
    const r = db.transaction(store).objectStore(store)[method](...args);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

/* ---------- encryption ---------- */
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
async function lockWith(key, bytes) {
  const iv = random(12);
  return { iv, data: await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes) };
}
const unlockWith = (key, box) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv }, key, box.data);

async function pinKey(pin, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function setUp(pin) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
  const salt = random(16);
  const priv = await lockWith(await pinKey(pin, salt), await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const pub = await crypto.subtle.exportKey('spki', pair.publicKey);
  const draftKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  await write(['meta'], (s) => {
    s('meta').put({ salt, priv, pub, since: Date.now() }, 'setup');
    s('meta').put(draftKey, 'draftKey');
    s('meta').put(0, 'finished');
  });
}
async function unlock(pin) {
  const setup = await read('meta', 'get', 'setup');
  const bytes = await unlockWith(await pinKey(pin, setup.salt), setup.priv);
  privateKey = await crypto.subtle.importKey('pkcs8', bytes, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
}
async function seal(payload) {
  const setup = await read('meta', 'get', 'setup');
  const pub = await crypto.subtle.importKey('spki', setup.pub, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  const raw = random(32);
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const box = await lockWith(key, enc.encode(JSON.stringify(payload)));
  return { ...box, wrapped: await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, raw) };
}
async function openRecord(rec) {
  const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, rec.wrapped);
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  return JSON.parse(dec.decode(await unlockWith(key, rec)));
}

/* ---------- unfinished form ---------- */
let saving = null;
let saveAgain = false;
let finishing = false;
function saveDraft() {
  if (finishing) return Promise.resolve();
  if (saving) { saveAgain = true; return saving; }
  setSaved('Saving…', '');
  saving = (async () => {
    try {
      do {
        saveAgain = false;
        const box = await lockWith(await read('meta', 'get', 'draftKey'), enc.encode(JSON.stringify(draft)));
        await write(['draft'], (s) => s('draft').put(box, 'answers'));
      } while (saveAgain);
      setSaved('Saved on this device', 'ok');
    } catch (e) {
      setSaved('Not saved. Tell staff before you continue.', 'bad');
      throw e;
    } finally { saving = null; }
  })();
  saving.catch(() => {});
  return saving;
}
function setSaved(text, tone) {
  const n = document.getElementById('saved');
  if (n) { n.textContent = text; n.className = tone; }
}
async function loadDraft() {
  const box = await read('draft', 'get', 'answers');
  if (!box) return null;
  return JSON.parse(dec.decode(await unlockWith(await read('meta', 'get', 'draftKey'), box)));
}
async function savePhoto(dataUrl) {
  const box = await lockWith(await read('meta', 'get', 'draftKey'), enc.encode(dataUrl));
  await write(['draft'], (s) => s('draft').put(box, 'photo'));
}
async function loadPhoto() {
  const box = await read('draft', 'get', 'photo');
  return box ? dec.decode(await unlockWith(await read('meta', 'get', 'draftKey'), box)) : null;
}
async function shrink(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const k = Math.min(1, 1600 / Math.max(img.naturalWidth, img.naturalHeight));
    const c = el('canvas', { width: Math.round(img.naturalWidth * k), height: Math.round(img.naturalHeight * k) });
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
    return c.toDataURL('image/jpeg', 0.85);
  } finally { URL.revokeObjectURL(url); }
}

/* ---------- signature: stored as pen strokes, so it survives rotation and restarts ---------- */
function drawStrokes(canvas, strokes) {
  const w = canvas.clientWidth || 600;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = w * ratio;
  canvas.height = (w / 3) * ratio;
  const g = canvas.getContext('2d');
  g.lineWidth = 2.5 * ratio; g.lineCap = g.lineJoin = 'round'; g.strokeStyle = g.fillStyle = '#111';
  for (const s of strokes) {
    if (s.length === 1) { g.beginPath(); g.arc(s[0][0] * canvas.width, s[0][1] * canvas.height, 2 * ratio, 0, 7); g.fill(); continue; }
    g.beginPath();
    s.forEach(([x, y], i) => g[i ? 'lineTo' : 'moveTo'](x * canvas.width, y * canvas.height));
    g.stroke();
  }
}
function signaturePad(onEnd) {
  const canvas = el('canvas', { class: 'sign', role: 'img', 'aria-label': 'Signature area' });
  let current = null;
  const at = (e) => {
    const r = canvas.getBoundingClientRect();
    return [+((e.clientX - r.left) / r.width).toFixed(4), +((e.clientY - r.top) / r.height).toFixed(4)];
  };
  canvas.addEventListener('pointerdown', (e) => {
    if (current) return;
    e.preventDefault();
    canvas.setPointerCapture(e.pointerId);
    current = { id: e.pointerId, pts: [at(e)] };
    draft.signature.push(current.pts);
    drawStrokes(canvas, draft.signature);
  });
  canvas.addEventListener('pointermove', (e) => {
    if (!current || e.pointerId !== current.id) return;
    current.pts.push(at(e));
    drawStrokes(canvas, draft.signature);
  });
  const end = (e) => { if (current && e.pointerId === current.id) { current = null; onEnd(); } };
  canvas.addEventListener('pointerup', end);
  canvas.addEventListener('pointercancel', end);
  return canvas;
}
window.addEventListener('resize', () => {
  const c = document.querySelector('canvas.sign');
  if (c && c.strokes) drawStrokes(c, c.strokes());
});

/* ---------- screens ---------- */
function pinInput(label, id) {
  return el('label', { class: 'field' }, el('span', { class: 'label' }, label),
    el('input', { type: 'password', inputMode: 'numeric', autocomplete: 'off', maxLength: 6, class: 'pin', id }));
}

function setupScreen() {
  const err = el('p', { class: 'error', role: 'alert' });
  const button = el('button', { class: 'primary', type: 'submit' }, 'Start the test');
  const installed = matchMedia('(display-mode: standalone)').matches || navigator.standalone;
  show('setup',
    el('h1', {}, 'Set up the offline test'),
    el('p', {}, 'This checks that forms survive with no internet. Nothing you enter leaves this device.'),
    installed ? null : el('p', { class: 'warn' }, 'On the iPad, add this page to the Home Screen first, then open it from there. The browser and the Home Screen app keep separate records.'),
    el('form', { onsubmit: async (e) => {
      e.preventDefault();
      const a = document.getElementById('pin1').value, b = document.getElementById('pin2').value;
      if (!/^\d{6}$/.test(a)) { err.textContent = 'Use exactly 6 digits.'; return; }
      if (a !== b) { err.textContent = 'The two PINs are different.'; return; }
      button.disabled = true; err.textContent = ''; button.textContent = 'Setting up…';
      try {
        if (navigator.storage && navigator.storage.persist) await navigator.storage.persist();
        await setUp(a); await unlock(a); await home();
      } catch (x) { err.textContent = 'Setup failed. Close the app and try again.'; button.disabled = false; button.textContent = 'Start the test'; }
    } },
      pinInput('Choose a 6-digit staff PIN', 'pin1'), pinInput('Enter it again', 'pin2'), err, button),
    el('p', { class: 'muted' }, 'Write the PIN down. It can’t be recovered. Don’t use the iPad’s own passcode.'));
}

function lockScreen(heading, text, back) {
  privateKey = null;
  const err = el('p', { class: 'error', role: 'alert' });
  const button = el('button', { class: 'primary', type: 'submit' }, 'Unlock');
  show('lock',
    el('h1', {}, heading), el('p', {}, text),
    el('form', { onsubmit: async (e) => {
      e.preventDefault();
      const input = document.getElementById('pin');
      const wait = Number(localStorage.getItem('waitUntil') || 0) - Date.now();
      if (wait > 0) { err.textContent = `Too many tries. Wait ${Math.ceil(wait / 1000)} seconds.`; return; }
      button.disabled = true; err.textContent = '';
      try {
        await unlock(input.value);
        localStorage.removeItem('tries'); localStorage.removeItem('waitUntil');
        lastTouch = Date.now();
        await write(['meta'], (s) => s('meta').put('staff', 'mode'));
        await home();
      } catch (x) {
        const tries = Number(localStorage.getItem('tries') || 0) + 1;
        localStorage.setItem('tries', tries);
        if (tries >= 5) localStorage.setItem('waitUntil', Date.now() + 30000 * (tries - 4));
        err.textContent = 'That PIN isn’t right.';
        input.value = ''; button.disabled = false; input.focus();
      }
    } }, pinInput('Staff PIN', 'pin'), err,
      el('div', { class: 'row' }, button, back ? el('button', { type: 'button', class: 'plain', onclick: back }, 'Back to the form') : null)));
}

async function health() {
  const persisted = navigator.storage && navigator.storage.persisted ? await navigator.storage.persisted() : false;
  const cached = 'caches' in window && !!(await caches.match('app.js')) && !!(navigator.serviceWorker && navigator.serviceWorker.controller);
  const installed = matchMedia('(display-mode: standalone)').matches || !!navigator.standalone;
  return { persisted, cached, installed };
}

async function home() {
  const [records, finished, setup, h, unfinished] = await Promise.all([
    read('records', 'getAll'), read('meta', 'get', 'finished'), read('meta', 'get', 'setup'), health(), loadDraft()]);
  if (!privateKey) return lockScreen('Staff area locked', 'Enter the staff PIN to continue.');
  records.sort((a, b) => b.at - a.at);
  const waiting = records.filter((r) => !r.synced).length;
  const lost = finished - records.length;
  const msg = el('p', { class: 'muted', role: 'status', id: 'msg' });
  const yes = (ok, good, bad) => el('dd', { class: ok ? 'ok' : 'warn' }, ok ? good : bad);

  show('home',
    el('div', { class: 'row between' }, el('h1', {}, 'Offline test'),
      el('button', { onclick: () => lockScreen('Staff area locked', 'Enter the staff PIN to continue.') }, 'Lock')),
    el('p', { class: 'status ' + (lost ? 'bad' : waiting ? 'warn' : 'ok'), id: 'status' },
      lost ? `${plural(lost, 'form is', 'forms are')} missing` : waiting ? `${plural(waiting, 'form', 'forms')} waiting to sync` : records.length ? 'All forms synced' : 'No forms yet'),
    el('p', { class: 'muted', id: 'counts' }, `${finished} finished, ${records.length} found on this device. Test started ${when(setup.since)}.`),
    el('div', { class: 'row' },
      unfinished
        ? el('button', { class: 'primary', onclick: startForm }, 'Continue the unfinished form')
        : el('button', { class: 'primary', onclick: startForm }, 'New test form'),
      el('button', { disabled: !records.length, onclick: () => checkAll(msg) }, 'Check every form'),
      el('button', { disabled: !waiting, onclick: () => practiceSync(msg) }, 'Practise sync')),
    msg,
    el('p', { class: 'muted' }, 'Practise sync only checks the connection and marks forms as synced. It sends no answers.'),
    el('h2', {}, 'Saved forms'),
    records.length ? el('ul', { class: 'list' }, ...records.map((r) => el('li', {},
      el('div', {}, `Test client ${r.n}`, el('small', {}, `${when(r.at)}, ${r.synced ? 'synced' : 'waiting'}`)),
      el('button', { onclick: () => viewRecord(r) }, 'Open')))) : el('p', { class: 'muted' }, 'Finished forms appear here.'),
    el('h2', {}, 'This device'),
    el('dl', {},
      el('dt', {}, 'Opened from the Home Screen'), yes(h.installed, 'Yes', 'No. Test the Home Screen version'),
      el('dt', {}, 'App stored for offline use'), yes(h.cached, 'Yes', 'Not yet. Stay online, then close and reopen'),
      el('dt', {}, 'Protected storage'), yes(h.persisted, 'Granted', 'Not granted. The iPad could clear data if space runs low'),
      el('dt', {}, 'Version'), el('dd', {}, VERSION)),
    el('h2', {}, 'Start again'),
    resetControl());
}

function resetControl() {
  const box = el('div', { class: 'row' });
  const first = () => box.replaceChildren(el('button', { class: 'danger', onclick: () => box.replaceChildren(
    el('button', { class: 'danger', onclick: async () => {
      await write(['meta', 'draft', 'records'], (s) => { s('meta').clear(); s('draft').clear(); s('records').clear(); });
      localStorage.clear(); privateKey = null; draft = null; setupScreen();
    } }, 'Yes, delete all test forms'), el('button', { onclick: first }, 'Cancel')) }, 'Delete all test data'));
  first();
  return box;
}

async function checkAll(msg) {
  msg.textContent = 'Checking…';
  const records = await read('records', 'getAll');
  let good = 0;
  for (const r of records) {
    try { const p = await openRecord(r); if (p.id === r.id && p.signature.length) good++; } catch (e) { /* counted as unreadable */ }
  }
  const bad = records.length - good;
  msg.textContent = bad ? `${plural(bad, 'form', 'forms')} can’t be read.` : `${plural(good, 'form', 'forms')} opened and read correctly.`;
  msg.className = bad ? 'bad' : 'ok';
}

async function practiceSync(msg) {
  msg.className = 'muted'; msg.textContent = 'Checking the connection…';
  try {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), 8000);
    const r = await fetch('manifest.webmanifest?connection-check=' + Date.now(), { cache: 'no-store', signal: stop.signal });
    clearTimeout(timer);
    if (!r.ok) throw new Error('No reply');
  } catch (e) {
    msg.className = 'warn'; msg.textContent = 'No internet. The forms are still saved on this device.'; return;
  }
  const records = await read('records', 'getAll');
  await write(['records'], (s) => records.forEach((x) => s('records').put({ ...x, synced: true })));
  await home();
}

async function viewRecord(r) {
  let p;
  try { p = await openRecord(r); } catch (e) {
    const m = document.getElementById('msg'); m.className = 'bad'; m.textContent = `Test client ${r.n} can’t be read.`; return;
  }
  const canvas = el('canvas', { class: 'sign', role: 'img', 'aria-label': 'Saved signature' });
  canvas.strokes = () => p.signature;
  show('view',
    el('button', { class: 'plain', onclick: home }, 'Back'),
    el('h1', {}, p.name), el('p', { class: 'muted' }, `Signed ${when(p.at)}`),
    el('dl', {},
      el('dt', {}, 'Any changes since the last visit?'), el('dd', {}, p.changed === 'yes' ? 'Yes' : 'No'),
      el('dt', {}, 'Details'), el('dd', {}, p.details || 'None'),
      el('dt', {}, 'Agreed to the test statement'), el('dd', {}, 'Yes')),
    el('h2', {}, 'Signature'), canvas,
    p.photo ? el('h2', {}, 'Photo') : null,
    p.photo ? el('img', { class: 'photo', src: p.photo, alt: 'Photo attached to this test form' }) : null);
  drawStrokes(canvas, p.signature);
}

async function startForm() {
  draft = await loadDraft();
  if (!draft) {
    const n = (await read('meta', 'get', 'finished')) + 1;
    draft = { id: crypto.randomUUID(), n, name: `Test client ${n}`, changed: '', details: '', agreed: false, signature: [] };
    const box = await lockWith(await read('meta', 'get', 'draftKey'), enc.encode(JSON.stringify(draft)));
    await write(['draft', 'meta'], (s) => { s('draft').put(box, 'answers'); s('meta').put('client', 'mode'); });
  } else {
    await write(['meta'], (s) => s('meta').put('client', 'mode'));
  }
  privateKey = null; // the client must not be able to reach other forms
  await formScreen();
}

async function formScreen() {
  const photo = await loadPhoto();
  const err = el('p', { class: 'error', role: 'alert' });
  const change = (fn) => (e) => { fn(e.target); saveDraft(); };

  const details = el('label', { class: 'field', hidden: draft.changed !== 'yes' },
    el('span', { class: 'label' }, 'What has changed? (make something up)'),
    el('textarea', { value: draft.details, autocomplete: 'off', oninput: change((t) => { draft.details = t.value; }) }));
  const radio = (value, text) => el('label', { class: 'choice' },
    el('input', { type: 'radio', name: 'changed', value, checked: draft.changed === value,
      onchange: change(() => { draft.changed = value; details.hidden = value !== 'yes'; }) }), text);

  const canvas = signaturePad(() => saveDraft());
  canvas.strokes = () => draft.signature;

  const photoBox = el('div');
  const drawPhoto = (src) => {
    const status = el('p', { class: 'muted', role: 'status' });
    photoBox.replaceChildren(
      ...(src ? [el('img', { class: 'photo', src, alt: 'Attached test photo' })] : []),
      el('div', { class: 'row' },
        el('label', { class: 'file' }, src ? 'Replace photo' : 'Add a photo',
          el('input', { type: 'file', accept: 'image/*', onchange: async (e) => {
            const f = e.target.files[0]; if (!f) return;
            status.textContent = 'Saving photo…';
            try { const d = await shrink(f); await savePhoto(d); drawPhoto(d); }
            catch (x) { status.textContent = 'That photo couldn’t be saved. Try again.'; status.className = 'bad'; }
          } })),
        src ? el('button', { type: 'button', class: 'plain', onclick: async () => { await write(['draft'], (s) => s('draft').delete('photo')); drawPhoto(null); } }, 'Remove') : null),
      status);
  };
  drawPhoto(photo);

  const finish = el('button', { class: 'primary', type: 'submit' }, 'Sign and finish');
  show('form',
    el('div', { class: 'saved' }, el('span', { id: 'saved', role: 'status', class: 'ok' }, 'Saved on this device'),
      el('button', { type: 'button', class: 'plain', onclick: async () => { await saveDraft(); lockScreen('Staff only', 'The form is saved. Enter the staff PIN to leave it.', formScreen); } }, 'Staff')),
    el('h1', {}, 'Visit form'),
    el('form', { noValidate: true, onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = !draft.changed ? 'Choose yes or no for changes.' : !draft.agreed ? 'Tick the statement.' : !draft.signature.length ? 'Add a signature.' : '';
      if (err.textContent) return;
      finish.disabled = true; finish.textContent = 'Saving…';
      try { await finishForm(); } catch (x) {
        finish.disabled = false; finish.textContent = 'Sign and finish';
        err.textContent = 'The form wasn’t finished, but your answers are still here. Try again.';
      }
    } },
      el('label', { class: 'field' }, el('span', { class: 'label' }, 'Name'), el('input', { type: 'text', value: draft.name, readOnly: true })),
      el('fieldset', {}, el('legend', {}, 'Any changes in your health since your last visit?'), radio('no', 'No changes'), radio('yes', 'Yes, something has changed')),
      details,
      el('fieldset', {}, el('legend', {}, 'Photo (optional, of an object, not a person)'), photoBox),
      el('fieldset', {}, el('legend', {}, 'Statement'),
        el('label', { class: 'choice' }, el('input', { type: 'checkbox', checked: draft.agreed, onchange: change((t) => { draft.agreed = t.checked; }) }), 'I understand this is a test and I have used invented details.')),
      el('fieldset', {}, el('legend', {}, 'Signature'), canvas,
        el('button', { type: 'button', class: 'plain', onclick: () => { draft.signature = []; drawStrokes(canvas, []); saveDraft(); } }, 'Clear signature')),
      err, finish));
  drawStrokes(canvas, draft.signature);
}

async function finishForm() {
  app.inert = true; // no more edits while the form is being sealed
  try { await sealAndStore(); } finally { finishing = false; app.inert = false; }
  returnScreen();
}
async function sealAndStore() {
  await saveDraft();
  finishing = true;
  const at = Date.now();
  const box = await seal({ ...draft, at, photo: await loadPhoto() });
  const finished = (await read('meta', 'get', 'finished')) + 1;
  // One all-or-nothing step: the finished form is stored and the draft removed together.
  await write(['records', 'draft', 'meta'], (s) => {
    s('records').add({ id: draft.id, n: draft.n, at, synced: false, ...box });
    s('draft').clear();
    s('meta').put(finished, 'finished');
    s('meta').put('return', 'mode');
  });
  draft = null;
}
const returnScreen = () => lockScreen('Thank you. Your form is saved.', 'Please return the iPad to Monika.');

/* ---------- locking ---------- */
const staffScreen = () => screen === 'home' || screen === 'view';
for (const t of ['pointerdown', 'keydown']) addEventListener(t, () => { lastTouch = Date.now(); }, true);
setInterval(() => {
  if (staffScreen() && Date.now() - lastTouch > LOCK_AFTER) lockScreen('Staff area locked', 'Enter the staff PIN to continue.');
}, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'hidden') return;
  if (staffScreen()) lockScreen('Staff area locked', 'Enter the staff PIN to continue.');
  else if (screen === 'form' && draft) saveDraft();
});

/* ---------- start ---------- */
(async () => {
  try {
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
    db = await openDb();
    if (!(await read('meta', 'get', 'setup'))) return setupScreen();
    const mode = await read('meta', 'get', 'mode');
    draft = await loadDraft();
    if (mode === 'client' && draft) return formScreen(); // carry on exactly where the client stopped
    if (mode === 'return') return returnScreen();
    lockScreen('Staff area locked', 'Enter the staff PIN to continue.');
  } catch (e) {
    show('error', el('h1', {}, 'The app couldn’t open its storage'),
      el('p', {}, 'Close it fully and open it again. If this continues, take a screenshot. Don’t delete the app, as that removes its saved forms.'),
      el('p', { class: 'muted' }, String(e && e.name || e)));
  }
})();
