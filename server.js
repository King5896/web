const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8787;
const HOST = process.env.HOST || '0.0.0.0';
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const VERIFY_RADIUS_M = 5;

fs.mkdirSync(DATA_DIR, { recursive: true });

function defaultDb() {
  return {
    meta: { counters: { officer: 0, site: 0, checkpoint: 0, patrol: 0 } },
    settings: {
      websiteName: 'SMART SECURITY PATROL',
      company: '',
      logoText: 'SP',
      ownerName: 'Umayanga Samaravickrama',
      ownerEmail: 'kavinduumayanga737@gmail.com',
      ownerPhone: '0702547276',
      ownerPhoto: '',
      language: 'en'
    },
    users: [], officers: [], supervisors: [], sites: [], checkpoints: [], routes: [],
    patrols: [], attendance: [], gpsLogs: [], incidents: [], sosAlerts: [],
    notifications: [], audit: [], sessions: {}
  };
}
function loadDb() {
  try {
    if (!fs.existsSync(DB_FILE)) return defaultDb();
    const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const d = defaultDb();
    for (const k of Object.keys(d)) if (db[k] === undefined) db[k] = d[k];
    db.meta = db.meta || d.meta; db.meta.counters = db.meta.counters || d.meta.counters;
    db.settings = { ...d.settings, ...(db.settings || {}) };
    return db;
  } catch { return defaultDb(); }
}
let db = loadDb();
function saveDb() { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); }
saveDb();

function id(prefix) { return prefix + '-' + crypto.randomBytes(5).toString('hex'); }
function now() { return new Date().toISOString(); }
function nextCode(kind, prefix, pad) {
  db.meta.counters[kind] = (db.meta.counters[kind] || 0) + 1;
  return prefix + '-' + String(db.meta.counters[kind]).padStart(pad, '0');
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(String(password), salt, 64).toString('hex');
}
function verifyPassword(password, stored) {
  try {
    if (!stored || !stored.includes(':')) return false;
    const [salt, hash] = stored.split(':');
    const test = crypto.scryptSync(String(password || ''), salt, 64);
    const expected = Buffer.from(hash, 'hex');
    return expected.length === test.length && crypto.timingSafeEqual(expected, test);
  } catch { return false; }
}
function normalizeRole(r) {
  if (r === 'Super Admin') return 'Super Admin';
  if (r === 'Supervisor') return 'Supervisor';
  return 'Security Officer';
}
function publicUser(u) {
  return u ? { id: u.id, username: u.username, name: u.name, role: normalizeRole(u.role), officerId: u.officerId || null, supervisorId: u.supervisorId || null, active: u.active !== false, mustChangePassword: !!u.mustChangePassword, lastLoginAt: u.lastLoginAt || null } : null;
}
function audit(actor, action, details) {
  db.audit.unshift({ id: id('AUD'), at: now(), actor: actor ? actor.username : 'system', action, details: String(details || '') });
  db.audit = db.audit.slice(0, 1000);
}
function notify(title, message, type, role, userId) {
  db.notifications.unshift({ id: id('NOT'), title, message, type: type || 'info', role: role || null, userId: userId || null, read: false, createdAt: now() });
  db.notifications = db.notifications.slice(0, 500);
}
function send(res, status, body, type = 'application/json') {
  const data = type === 'application/json' ? JSON.stringify(body) : body;
  res.writeHead(status, { 'Content-Type': type + '; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(data);
}
function parseBody(req) {
  return new Promise(resolve => {
    let raw = ''; let tooLarge = false;
    req.on('data', c => { raw += c; if (raw.length > 8000000) tooLarge = true; });
    req.on('end', () => { if (tooLarge) return resolve({ __tooLarge: true }); try { resolve(raw ? JSON.parse(raw) : {}); } catch { resolve({}); } });
  });
}
function cookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return out;
}
function currentUser(req) {
  const token = cookies(req).sp_session;
  const s = token && db.sessions[token];
  if (!s || s.expires < Date.now()) return null;
  return db.users.find(x => x.id === s.userId && x.active !== false) || null;
}
function isSuper(u) { return !!u && normalizeRole(u.role) === 'Super Admin'; }
function isSupervisor(u) { return !!u && normalizeRole(u.role) === 'Supervisor'; }
function isOfficer(u) { return !!u && normalizeRole(u.role) === 'Security Officer'; }
function isManager(u) { return isSuper(u) || isSupervisor(u); }
function requireManager(res, u) { if (!isManager(u)) { send(res, 403, { error: 'Supervisor or Super Admin access required.' }); return false; } return true; }
function requireSuper(res, u) { if (!isSuper(u)) { send(res, 403, { error: 'Super Admin access required.' }); return false; } return true; }
function requireOfficer(res, u) { if (!isOfficer(u)) { send(res, 403, { error: 'Only Security Officers can do this.' }); return false; } return true; }
function pick(obj, fields) { const out = {}; for (const f of fields) if (obj[f] !== undefined) out[f] = obj[f]; return out; }
function numOrNull(v) { if (v === undefined || v === null || v === '') return null; const n = Number(v); return Number.isFinite(n) ? n : null; }
function validCoords(lat, lng) { return lat !== null && lng !== null && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180; }
function haversineM(lat1, lng1, lat2, lng2) {
  const R = 6371000, toRad = d => d * Math.PI / 180;
  const dLat = toRad(lat2 - lat1), dLng = toRad(lng2 - lng1);
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
}
function round1(n) { return Math.round(n * 10) / 10; }
function cleanPhoto(body) {
  const p = String(body.photoDataUrl || '');
  if (!p) return '';
  if (p.length > 3000000) throw new Error('Photo is too large. Please choose a smaller photo.');
  if (!/^data:image\/(png|jpeg|jpg|webp);base64,/.test(p)) throw new Error('Photo must be a PNG, JPG or WebP image.');
  return p;
}
function mapsUrlFor(lat, lng, existing) {
  if (existing) return existing;
  return validCoords(lat, lng) ? `https://www.google.com/maps?q=${lat},${lng}` : '';
}
function parseCoordsFromText(text) {
  if (!text) return null;
  const t = decodeURIComponent(String(text));
  const patterns = [
    /[?&]q=(-?\d{1,3}\.\d+),\s*(-?\d{1,3}\.\d+)/,
    /[?&]ll=(-?\d{1,3}\.\d+),\s*(-?\d{1,3}\.\d+)/,
    /[?&]center=(-?\d{1,3}\.\d+),\s*(-?\d{1,3}\.\d+)/,
    /@(-?\d{1,3}\.\d+),\s*(-?\d{1,3}\.\d+)/,
    /!3d(-?\d{1,3}\.\d+)!4d(-?\d{1,3}\.\d+)/,
    /(-?\d{1,3}\.\d{4,}),\s*(-?\d{1,3}\.\d{4,})/
  ];
  for (const re of patterns) {
    const m = t.match(re);
    if (m) {
      const latitude = Number(m[1]), longitude = Number(m[2]);
      if (validCoords(latitude, longitude)) return { latitude, longitude };
    }
  }
  return null;
}
async function resolveMapLink(link) {
  const raw = String(link || '').trim();
  if (!raw) throw new Error('Google Maps link is required.');
  let coords = parseCoordsFromText(raw);
  if (coords) return coords;
  if (!/^https?:\/\//i.test(raw)) throw new Error('Could not read GPS coordinates from that map link. Please paste a Google Maps link.');
  try {
    const res = await fetch(raw, { redirect: 'follow', headers: { 'User-Agent': 'Mozilla/5.0' } });
    coords = parseCoordsFromText(res.url);
    if (coords) return coords;
    const body = await res.text();
    coords = parseCoordsFromText(body);
    if (coords) return coords;
  } catch {}
  throw new Error('Could not read GPS coordinates from that map link. Please paste a Google Maps link or enter latitude/longitude manually.');
}
async function coordsFromBody(body, existing) {
  const linkRaw = body.mapsUrl ?? body.googleMapsUrl ?? body.mapLink;
  const hasLink = linkRaw !== undefined;
  const mapsUrl = hasLink ? String(linkRaw || '').trim() : (existing ? existing.mapsUrl || '' : '');
  let latitude = existing ? numOrNull(existing.latitude) : null;
  let longitude = existing ? numOrNull(existing.longitude) : null;
  const latProvided = body.latitude !== undefined && body.latitude !== '';
  const lngProvided = body.longitude !== undefined && body.longitude !== '';
  if (latProvided) latitude = numOrNull(body.latitude);
  if (lngProvided) longitude = numOrNull(body.longitude);
  const linkChanged = hasLink && mapsUrl && (!existing || mapsUrl !== (existing.mapsUrl || ''));
  const coordsMissing = !validCoords(latitude, longitude);
  if (mapsUrl && (linkChanged || coordsMissing)) {
    const resolved = await resolveMapLink(mapsUrl);
    latitude = resolved.latitude; longitude = resolved.longitude;
  }
  if (mapsUrl && !validCoords(latitude, longitude)) {
    const resolved = await resolveMapLink(mapsUrl);
    latitude = resolved.latitude; longitude = resolved.longitude;
  }
  return { mapsUrl: mapsUrlFor(latitude, longitude, mapsUrl), latitude, longitude };
}
function createUser({ username, password, name, role, officerId = null, supervisorId = null, mustChangePassword = true }) {
  username = String(username || '').trim().toLowerCase(); role = normalizeRole(role);
  if (!username) throw new Error('Username is required.');
  if (!password || String(password).length < 6) throw new Error('Password must be at least 6 characters.');
  if (db.users.some(u => u.username === username)) throw new Error('Username already exists.');
  const u = { id: id('USR'), username, passwordHash: hashPassword(String(password)), name: name || username, role, officerId, supervisorId, active: true, mustChangePassword: !!mustChangePassword, createdAt: now(), lastLoginAt: null };
  db.users.push(u); return u;
}
function supervisorSiteIds(u) {
  if (isSuper(u)) return db.sites.map(s => s.id);
  const sup = db.supervisors.find(s => s.id === u.supervisorId);
  const ids = new Set(sup ? (sup.siteIds || []) : []);
  db.sites.forEach(s => { if (s.supervisorId === u.supervisorId) ids.add(s.id); });
  return [...ids];
}
function visibleSiteIds(u) {
  if (isSuper(u)) return db.sites.map(s => s.id);
  if (isSupervisor(u)) return supervisorSiteIds(u);
  const off = db.officers.find(o => o.id === u.officerId);
  return off && off.siteId ? [off.siteId] : [];
}
function filteredData(u) {
  const siteIds = new Set(visibleSiteIds(u));
  const officerIds = new Set(isSuper(u) ? db.officers.map(o => o.id) : isSupervisor(u) ? db.officers.filter(o => siteIds.has(o.siteId) || o.supervisorId === u.supervisorId).map(o => o.id) : (u.officerId ? [u.officerId] : []));
  const manager = isManager(u);
  return {
    settings: db.settings,
    user: publicUser(u),
    officers: db.officers.filter(o => officerIds.has(o.id)),
    supervisors: manager ? db.supervisors : db.supervisors.filter(s => s.id === (db.officers.find(o => o.id === u.officerId) || {}).supervisorId),
    sites: db.sites.filter(s => siteIds.has(s.id)),
    checkpoints: db.checkpoints.filter(c => siteIds.has(c.siteId)),
    routes: db.routes.filter(r => siteIds.has(r.siteId) && (manager || r.officerId === u.officerId)),
    patrols: db.patrols.filter(p => officerIds.has(p.officerId)),
    attendance: db.attendance.filter(a => officerIds.has(a.officerId)),
    gpsLogs: db.gpsLogs.filter(g => officerIds.has(g.officerId)).slice(0, 200),
    incidents: db.incidents.filter(i => manager ? siteIds.has(i.siteId) || officerIds.has(i.officerId) : i.officerId === u.officerId),
    sosAlerts: db.sosAlerts.filter(s => manager ? siteIds.has(s.siteId) || officerIds.has(s.officerId) : s.officerId === u.officerId),
    notifications: db.notifications.filter(n => !n.userId || n.userId === u.id || (n.role && n.role === normalizeRole(u.role))),
    users: isSuper(u) ? db.users.map(publicUser) : [],
    audit: isSuper(u) ? db.audit.slice(0, 200) : []
  };
}
function officerOnDuty(officerId) {
  return db.attendance.some(a => a.officerId === officerId && !a.clockOut);
}
function routeProgress(patrol) {
  const total = patrol.scans.length;
  const done = patrol.scans.filter(s => s.status === 'Completed').length;
  return { total, done, remaining: total - done };
}
function refreshPatrol(patrol) {
  const { total, done } = routeProgress(patrol);
  patrol.completedCheckpoints = done;
  patrol.missedCheckpoints = patrol.scans.filter(s => s.status === 'Missed').length;
  if (total && done === total) { patrol.status = 'Completed'; patrol.endedAt = patrol.endedAt || now(); }
}
function reportData(period) {
  const ms = period === 'monthly' ? 30 * 864e5 : period === 'weekly' ? 7 * 864e5 : 864e5;
  const since = Date.now() - ms;
  const inRange = d => d && new Date(d).getTime() >= since;
  const patrols = db.patrols.filter(p => inRange(p.startedAt));
  const scans = patrols.flatMap(p => p.scans.map(s => ({ patrolRef: p.ref, officerId: p.officerId, ...s })));
  return {
    period,
    generatedAt: now(),
    summary: {
      officers: db.officers.length,
      activeOfficers: db.officers.filter(o => o.status === 'Active').length,
      sites: db.sites.length,
      checkpoints: db.checkpoints.length,
      patrols: patrols.length,
      completedPatrols: patrols.filter(p => p.status === 'Completed').length,
      checkpointScans: scans.filter(s => s.status === 'Completed').length,
      missedCheckpoints: scans.filter(s => s.status === 'Missed').length,
      attendance: db.attendance.filter(a => inRange(a.clockIn)).length,
      incidents: db.incidents.filter(i => inRange(i.createdAt)).length,
      pendingIncidents: db.incidents.filter(i => i.status === 'Pending').length,
      sosAlerts: db.sosAlerts.filter(s => inRange(s.createdAt)).length
    },
    patrols, scans,
    attendance: db.attendance.filter(a => inRange(a.clockIn)),
    incidents: db.incidents.filter(i => inRange(i.createdAt))
  };
}
function toCsv(report) {
  const rows = [['Type', 'Reference', 'Officer', 'Checkpoint', 'Status', 'Time', 'DistanceM', 'Verified']];
  report.scans.forEach(s => rows.push(['CheckpointScan', s.patrolRef, s.officerId, s.checkpointName || s.checkpointId, s.status, s.serverAt || s.arrivalAt || '', s.distanceM ?? '', s.verified ? 'yes' : 'no']));
  report.attendance.forEach(a => rows.push(['Attendance', a.id, a.officerId, '', a.clockOut ? 'Clocked Out' : 'On Duty', a.clockIn, '', '']));
  report.incidents.forEach(i => rows.push(['Incident', i.id, i.officerId || '', i.title, i.status, i.createdAt, '', '']));
  return rows.map(r => r.map(v => '"' + String(v ?? '').replace(/"/g, '""') + '"').join(',')).join('\n');
}

async function api(req, res, url) {
  const method = req.method, p = url.pathname;
  if (p === '/api/status' && method === 'GET') return send(res, 200, { setupRequired: db.users.length === 0, settings: db.settings, user: publicUser(currentUser(req)) });
  const body = ['POST', 'PUT', 'PATCH'].includes(method) ? await parseBody(req) : {};
  if (body.__tooLarge) return send(res, 413, { error: 'Request is too large.' });

  if (p === '/api/setup' && method === 'POST') {
    if (db.users.length) return send(res, 409, { error: 'Setup already completed.' });
    try {
      const u = createUser({ username: body.username, password: body.password, name: body.name || db.settings.ownerName, role: 'Super Admin', mustChangePassword: false });
      db.settings.ownerName = body.name || db.settings.ownerName;
      db.settings.ownerEmail = body.email || db.settings.ownerEmail;
      db.settings.ownerPhone = body.phone || db.settings.ownerPhone;
      audit(u, 'setup', 'Super Admin created'); saveDb();
      return send(res, 201, { user: publicUser(u), settings: db.settings });
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p === '/api/login' && method === 'POST') {
    const u = db.users.find(x => x.username === String(body.username || '').trim().toLowerCase() && x.active !== false);
    if (!u || !verifyPassword(body.password, u.passwordHash)) return send(res, 401, { error: 'Invalid username or password.' });
    const token = crypto.randomBytes(32).toString('hex');
    db.sessions[token] = { userId: u.id, expires: Date.now() + 12 * 60 * 60 * 1000 };
    u.lastLoginAt = now(); audit(u, 'login', 'Signed in'); saveDb();
    res.setHeader('Set-Cookie', `sp_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200`);
    return send(res, 200, { user: publicUser(u) });
  }
  if (p === '/api/recover-access' && method === 'POST') {
    const owner = db.users.find(x => normalizeRole(x.role) === 'Super Admin' && x.active !== false);
    if (!owner) return send(res, 409, { error: 'Super Admin setup is required first.' });
    const normEmail = v => String(v || '').trim().toLowerCase();
    const normPhone = v => { const d = String(v || '').replace(/\D/g, ''); return d.length > 9 ? d.slice(-9) : d; };
    if (normEmail(body.email) !== normEmail(db.settings.ownerEmail) || normPhone(body.phone) !== normPhone(db.settings.ownerPhone)) {
      audit(owner, 'account_recovery_failed', 'Owner recovery details did not match'); saveDb();
      return send(res, 403, { error: 'The email or phone does not match the owner contact details saved in this system. Nothing was changed.' });
    }
    const username = String(body.username || '').trim().toLowerCase();
    if (!username) return send(res, 400, { error: 'New username is required.' });
    if (!body.password || String(body.password).length < 8) return send(res, 400, { error: 'New password must be at least 8 characters.' });
    if (db.users.some(x => x.id !== owner.id && x.username === username)) return send(res, 400, { error: 'Username already exists.' });
    owner.username = username;
    owner.passwordHash = hashPassword(String(body.password));
    owner.mustChangePassword = false;
    owner.active = true;
    for (const [token, s] of Object.entries(db.sessions || {})) if (s.userId === owner.id) delete db.sessions[token];
    audit(owner, 'account_recovery', 'Super Admin username and password reset from sign-in screen'); saveDb();
    return send(res, 200, { ok: true, username: owner.username });
  }

  const u = currentUser(req);
  if (!u) return send(res, 401, { error: 'Please sign in.' });
  if (p === '/api/logout' && method === 'POST') { const t = cookies(req).sp_session; if (t) delete db.sessions[t]; saveDb(); res.setHeader('Set-Cookie', 'sp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'); return send(res, 200, { ok: true }); }
  if (p === '/api/change-password' && method === 'POST') {
    if (!body.password || String(body.password).length < 6) return send(res, 400, { error: 'Password must be at least 6 characters.' });
    u.passwordHash = hashPassword(String(body.password)); u.mustChangePassword = false; audit(u, 'password', 'Password changed'); saveDb();
    return send(res, 200, { user: publicUser(u) });
  }
  if (p === '/api/data' && method === 'GET') return send(res, 200, filteredData(u));
  if (p === '/api/resolve-map-link' && method === 'POST') {
    try { return send(res, 200, await resolveMapLink(body.mapsUrl || body.link)); }
    catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p === '/api/settings' && method === 'PUT') {
    if (!requireSuper(res, u)) return;
    Object.assign(db.settings, pick(body, ['websiteName', 'company', 'logoText', 'ownerName', 'ownerEmail', 'ownerPhone', 'ownerPhoto', 'language']));
    audit(u, 'settings.update', 'Settings updated'); saveDb(); return send(res, 200, db.settings);
  }

  // Sites
  if (p === '/api/sites' && method === 'POST') {
    if (!requireManager(res, u)) return;
    try {
      const name = String(body.name || '').trim(); if (!name) return send(res, 400, { error: 'Site name is required.' });
      const coords = await coordsFromBody(body, null);
      const site = { id: id('SITE'), siteId: nextCode('site', 'SITE', 3), name, address: body.address || '', description: body.description || '', latitude: coords.latitude, longitude: coords.longitude, mapsUrl: coords.mapsUrl, supervisorId: body.supervisorId || null, status: body.status || 'Active', createdAt: now(), updatedAt: now() };
      db.sites.push(site); audit(u, 'site.create', site.siteId); saveDb(); return send(res, 201, site);
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p.startsWith('/api/sites/') && method === 'PUT') {
    if (!requireManager(res, u)) return;
    const site = db.sites.find(x => x.id === p.split('/').pop()); if (!site) return send(res, 404, { error: 'Site not found.' });
    try {
      const coords = await coordsFromBody(body, site);
      Object.assign(site, pick(body, ['name', 'address', 'description', 'supervisorId', 'status']), coords, { updatedAt: now() });
      if (site.supervisorId === '') site.supervisorId = null;
      audit(u, 'site.update', site.siteId); saveDb(); return send(res, 200, site);
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p.startsWith('/api/sites/') && method === 'DELETE') {
    if (!requireManager(res, u)) return;
    const site = db.sites.find(x => x.id === p.split('/').pop()); if (!site) return send(res, 404, { error: 'Site not found.' });
    site.status = 'Inactive'; audit(u, 'site.deactivate', site.siteId); saveDb(); return send(res, 200, { ok: true });
  }

  // Supervisors
  if (p === '/api/supervisors' && method === 'POST') {
    if (!requireSuper(res, u)) return;
    const s = { id: id('SUP'), name: body.name || '', mobile: body.mobile || '', email: body.email || '', siteIds: Array.isArray(body.siteIds) ? body.siteIds : [], status: 'Active', createdAt: now() };
    if (!s.name) return send(res, 400, { error: 'Name is required.' });
    db.supervisors.push(s);
    if (body.createLogin) { try { createUser({ username: body.username, password: body.password, name: s.name, role: 'Supervisor', supervisorId: s.id }); } catch (e) { db.supervisors.pop(); return send(res, 400, { error: e.message }); } }
    audit(u, 'supervisor.create', s.name); saveDb(); return send(res, 201, s);
  }
  if (p.startsWith('/api/supervisors/') && method === 'PUT') {
    if (!requireSuper(res, u)) return;
    const s = db.supervisors.find(x => x.id === p.split('/').pop()); if (!s) return send(res, 404, { error: 'Supervisor not found.' });
    Object.assign(s, pick(body, ['name', 'mobile', 'email', 'siteIds', 'status'])); audit(u, 'supervisor.update', s.name); saveDb(); return send(res, 200, s);
  }
  if (p.startsWith('/api/supervisors/') && method === 'DELETE') {
    if (!requireSuper(res, u)) return;
    const s = db.supervisors.find(x => x.id === p.split('/').pop()); if (!s) return send(res, 404, { error: 'Supervisor not found.' });
    s.status = 'Inactive'; db.users.forEach(x => { if (x.supervisorId === s.id) x.active = false; }); audit(u, 'supervisor.deactivate', s.name); saveDb(); return send(res, 200, { ok: true });
  }

  // Officers
  if (p === '/api/officers' && method === 'POST') {
    if (!requireManager(res, u)) return;
    const o = { id: id('OFF'), officerId: nextCode('officer', 'SEC', 4), fullName: body.fullName || '', nic: body.nic || '', mobile: body.mobile || '', email: body.email || '', siteId: body.siteId || null, supervisorId: body.supervisorId || null, status: body.status || 'Active', createdAt: now(), updatedAt: now() };
    if (!o.fullName) return send(res, 400, { error: 'Full name is required.' });
    db.officers.push(o);
    if (body.createLogin) { try { createUser({ username: body.username || o.officerId.toLowerCase(), password: body.password, name: o.fullName, role: 'Security Officer', officerId: o.id }); } catch (e) { db.officers.pop(); return send(res, 400, { error: e.message }); } }
    audit(u, 'officer.create', o.officerId); saveDb(); return send(res, 201, o);
  }
  if (p.startsWith('/api/officers/') && method === 'PUT') {
    if (!requireManager(res, u)) return;
    const o = db.officers.find(x => x.id === p.split('/').pop()); if (!o) return send(res, 404, { error: 'Officer not found.' });
    Object.assign(o, pick(body, ['fullName', 'nic', 'mobile', 'email', 'siteId', 'supervisorId', 'status']), { updatedAt: now() });
    if (o.siteId === '') o.siteId = null; if (o.supervisorId === '') o.supervisorId = null;
    audit(u, 'officer.update', o.officerId); saveDb(); return send(res, 200, o);
  }
  if (p.startsWith('/api/officers/') && method === 'DELETE') {
    if (!requireManager(res, u)) return;
    const o = db.officers.find(x => x.id === p.split('/').pop()); if (!o) return send(res, 404, { error: 'Officer not found.' });
    o.status = 'Inactive'; db.users.forEach(x => { if (x.officerId === o.id) x.active = false; }); audit(u, 'officer.deactivate', o.officerId); saveDb(); return send(res, 200, { ok: true });
  }

  // Checkpoints
  if (p === '/api/checkpoints' && method === 'POST') {
    if (!requireManager(res, u)) return;
    try {
      if (!body.siteId || !db.sites.some(s => s.id === body.siteId)) return send(res, 400, { error: 'Valid site is required.' });
      const coords = await coordsFromBody(body, null);
      const cp = { id: id('CP'), code: nextCode('checkpoint', 'CP', 4), name: body.name || 'Checkpoint', siteId: body.siteId, latitude: coords.latitude, longitude: coords.longitude, mapsUrl: coords.mapsUrl, status: body.status || 'Active', createdAt: now(), updatedAt: now() };
      cp.qrText = `SMARTPATROL:${cp.code}:${cp.id}`;
      db.checkpoints.push(cp); audit(u, 'checkpoint.create', cp.code); saveDb(); return send(res, 201, cp);
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p.startsWith('/api/checkpoints/') && method === 'PUT') {
    if (!requireManager(res, u)) return;
    const cp = db.checkpoints.find(x => x.id === p.split('/').pop()); if (!cp) return send(res, 404, { error: 'Checkpoint not found.' });
    try {
      if (body.siteId !== undefined && body.siteId !== cp.siteId && !body.confirmMove) return send(res, 400, { error: 'Confirm moving this checkpoint to another site.' });
      const coords = await coordsFromBody(body, cp);
      Object.assign(cp, pick(body, ['name', 'siteId', 'status']), coords, { updatedAt: now() });
      audit(u, 'checkpoint.update', cp.code); saveDb(); return send(res, 200, cp);
    } catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p.startsWith('/api/checkpoints/') && method === 'DELETE') {
    if (!requireManager(res, u)) return;
    const cp = db.checkpoints.find(x => x.id === p.split('/').pop()); if (!cp) return send(res, 404, { error: 'Checkpoint not found.' });
    cp.status = 'Inactive'; audit(u, 'checkpoint.deactivate', cp.code); saveDb(); return send(res, 200, { ok: true });
  }

  // Routes
  if (p === '/api/routes' && method === 'POST') {
    if (!requireManager(res, u)) return;
    const checkpointIds = Array.isArray(body.checkpointIds) ? body.checkpointIds : [];
    if (!body.siteId || !db.sites.some(s => s.id === body.siteId)) return send(res, 400, { error: 'Valid site is required.' });
    if (!checkpointIds.length) return send(res, 400, { error: 'Select at least one checkpoint.' });
    const r = { id: id('RTE'), name: body.name || 'Patrol Route', siteId: body.siteId, checkpointIds, officerId: body.officerId || null, supervisorId: body.supervisorId || null, startTime: body.startTime || '', expectedEndTime: body.expectedEndTime || '', shift: body.shift || 'Day', status: body.status || 'Active', createdAt: now(), updatedAt: now() };
    db.routes.push(r); audit(u, 'route.create', r.name); saveDb(); return send(res, 201, r);
  }
  if (p.startsWith('/api/routes/') && method === 'PUT') {
    if (!requireManager(res, u)) return;
    const r = db.routes.find(x => x.id === p.split('/').pop()); if (!r) return send(res, 404, { error: 'Route not found.' });
    Object.assign(r, pick(body, ['name', 'siteId', 'checkpointIds', 'officerId', 'supervisorId', 'startTime', 'expectedEndTime', 'shift', 'status']), { updatedAt: now() });
    audit(u, 'route.update', r.name); saveDb(); return send(res, 200, r);
  }
  if (p.startsWith('/api/routes/') && method === 'DELETE') {
    if (!requireManager(res, u)) return;
    const r = db.routes.find(x => x.id === p.split('/').pop()); if (!r) return send(res, 404, { error: 'Route not found.' });
    r.status = 'Inactive'; audit(u, 'route.deactivate', r.name); saveDb(); return send(res, 200, { ok: true });
  }

  // Duty / attendance
  if (p === '/api/duty/clock-in' && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    if (!u.officerId) return send(res, 400, { error: 'Officer profile is required.' });
    if (officerOnDuty(u.officerId)) return send(res, 409, { error: 'Already clocked in.' });
    const t = new Date();
    const scheduled = new Date(t); scheduled.setHours(8, 0, 0, 0);
    const late = Math.max(0, Math.round((t - scheduled) / 60000));
    const a = { id: id('ATT'), officerId: u.officerId, clockIn: t.toISOString(), clockOut: null, lateMinutes: late, overtimeMinutes: 0, latitude: numOrNull(body.latitude), longitude: numOrNull(body.longitude) };
    db.attendance.unshift(a); audit(u, 'attendance.clockIn', a.id); saveDb(); return send(res, 201, a);
  }
  if (p === '/api/duty/clock-out' && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    const a = db.attendance.find(x => x.officerId === u.officerId && !x.clockOut);
    if (!a) return send(res, 409, { error: 'No active duty found.' });
    a.clockOut = now();
    const minutes = Math.round((new Date(a.clockOut) - new Date(a.clockIn)) / 60000);
    a.overtimeMinutes = Math.max(0, minutes - 480);
    audit(u, 'attendance.clockOut', a.id); saveDb(); return send(res, 200, a);
  }
  if (p === '/api/gps' && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    if (!officerOnDuty(u.officerId)) return send(res, 403, { error: 'GPS logs are accepted only during authorized duty.' });
    const latitude = numOrNull(body.latitude), longitude = numOrNull(body.longitude);
    if (!validCoords(latitude, longitude)) return send(res, 400, { error: 'Valid GPS coordinates are required.' });
    const g = { id: id('GPS'), officerId: u.officerId, latitude, longitude, accuracy: numOrNull(body.accuracy), at: now(), source: body.source || 'duty' };
    db.gpsLogs.unshift(g); db.gpsLogs = db.gpsLogs.slice(0, 2000); saveDb(); return send(res, 201, g);
  }

  // Patrols
  if (p === '/api/patrols/start' && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    if (!u.officerId) return send(res, 400, { error: 'Officer profile is required.' });
    if (!officerOnDuty(u.officerId)) return send(res, 403, { error: 'Start duty before starting a patrol.' });
    const route = db.routes.find(r => r.id === body.routeId && r.status === 'Active');
    if (!route) return send(res, 404, { error: 'Active route not found.' });
    if (route.officerId && route.officerId !== u.officerId) return send(res, 403, { error: 'This route is assigned to another officer.' });
    const scans = route.checkpointIds.map(cid => {
      const cp = db.checkpoints.find(c => c.id === cid);
      return { checkpointId: cid, checkpointCode: cp ? cp.code : '', checkpointName: cp ? cp.name : cid, status: 'Pending', method: null, verified: false, manual: false, arrivalAt: null, serverAt: null, latitude: null, longitude: null, distanceM: null };
    });
    const patrol = { id: id('PAT'), ref: nextCode('patrol', 'PAT', 4), officerId: u.officerId, routeId: route.id, siteId: route.siteId, status: 'In Progress', startedAt: now(), endedAt: null, scans, completedCheckpoints: 0, missedCheckpoints: 0 };
    db.patrols.unshift(patrol); audit(u, 'patrol.start', patrol.ref); saveDb(); return send(res, 201, patrol);
  }
  const scanMatch = p.match(/^\/api\/patrols\/([^/]+)\/scan$/);
  if (scanMatch && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    const patrol = db.patrols.find(x => x.id === scanMatch[1]); if (!patrol) return send(res, 404, { error: 'Patrol not found.' });
    if (patrol.officerId !== u.officerId) return send(res, 403, { error: 'Only the patrol officer can scan checkpoints.' });
    if (patrol.status !== 'In Progress') return send(res, 409, { error: 'This patrol is not in progress.' });
    const code = String(body.code || '').trim();
    const cp = db.checkpoints.find(c => c.qrText === code || c.code === code || c.id === code);
    if (!cp) return send(res, 404, { error: 'Checkpoint code not recognized.' });
    const scan = patrol.scans.find(s => s.checkpointId === cp.id);
    if (!scan) return send(res, 403, { error: 'Checkpoint is not part of this patrol route.' });
    if (scan.status === 'Completed') return send(res, 409, { error: 'Duplicate scan rejected. This checkpoint was already submitted.' });
    if (cp.status !== 'Active') return send(res, 403, { error: 'Checkpoint is inactive.' });
    const methodType = body.method === 'manual' ? 'manual' : 'gps';
    const latitude = numOrNull(body.latitude), longitude = numOrNull(body.longitude);
    let distanceM = null, verified = false;
    if (methodType === 'gps') {
      if (!validCoords(latitude, longitude)) return send(res, 400, { error: 'GPS location is required for GPS verification.' });
      if (!validCoords(numOrNull(cp.latitude), numOrNull(cp.longitude))) return send(res, 400, { error: 'Checkpoint has no saved GPS coordinates. Use manual Submit Arrival.' });
      const d = haversineM(latitude, longitude, Number(cp.latitude), Number(cp.longitude));
      distanceM = round1(d);
      if (d > VERIFY_RADIUS_M) return send(res, 422, { error: `Location not verified. You are ${distanceM} m away; move ${Math.ceil(d - VERIFY_RADIUS_M)} m closer (within ${VERIFY_RADIUS_M} m).`, distanceM, remainingM: Math.ceil(d - VERIFY_RADIUS_M), radiusM: VERIFY_RADIUS_M });
      verified = true;
    }
    scan.status = 'Completed'; scan.method = methodType; scan.verified = verified; scan.manual = methodType === 'manual';
    scan.arrivalAt = body.clientAt || now(); scan.serverAt = now(); scan.latitude = latitude; scan.longitude = longitude; scan.distanceM = distanceM;
    refreshPatrol(patrol);
    if (validCoords(latitude, longitude)) db.gpsLogs.unshift({ id: id('GPS'), officerId: u.officerId, latitude, longitude, accuracy: numOrNull(body.accuracy), at: now(), source: 'checkpoint-scan' });
    audit(u, verified ? 'patrol.scan.verified' : 'patrol.scan.manual', `${patrol.ref} ${cp.code}`);
    saveDb(); return send(res, 200, { patrol, scan, distanceM, radiusM: VERIFY_RADIUS_M });
  }
  const endMatch = p.match(/^\/api\/patrols\/([^/]+)\/end$/);
  if (endMatch && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    const patrol = db.patrols.find(x => x.id === endMatch[1]); if (!patrol) return send(res, 404, { error: 'Patrol not found.' });
    if (patrol.officerId !== u.officerId) return send(res, 403, { error: 'Only the patrol officer can end this patrol.' });
    patrol.scans.forEach(s => { if (s.status === 'Pending') s.status = 'Missed'; });
    refreshPatrol(patrol);
    patrol.status = patrol.completedCheckpoints === patrol.scans.length ? 'Completed' : 'Missed';
    patrol.endedAt = now();
    if (patrol.missedCheckpoints) notify('Missed checkpoints', `${patrol.ref} ended with ${patrol.missedCheckpoints} missed checkpoint(s).`, 'patrol', 'Supervisor', null);
    audit(u, 'patrol.end', patrol.ref); saveDb(); return send(res, 200, patrol);
  }

  // Incidents
  if (p === '/api/incidents' && method === 'POST') {
    let photoDataUrl = '';
    try { photoDataUrl = cleanPhoto(body); } catch (e) { return send(res, 400, { error: e.message }); }
    const officerId = isOfficer(u) ? u.officerId : (body.officerId || null);
    const inc = { id: id('INC'), title: body.title || '', category: body.category || 'Other Incidents', description: body.description || '', siteId: body.siteId || null, officerId, priority: body.priority || 'Medium', status: 'Pending', photoDataUrl, photoName: String(body.photoName || '').slice(0, 120), latitude: numOrNull(body.latitude), longitude: numOrNull(body.longitude), reportedBy: u.username, createdAt: now(), updatedAt: now() };
    if (!inc.title) return send(res, 400, { error: 'Incident title is required.' });
    db.incidents.unshift(inc); notify('New incident', inc.title, 'incident', 'Supervisor', null); audit(u, 'incident.create', inc.title); saveDb(); return send(res, 201, inc);
  }
  if (p.startsWith('/api/incidents/') && method === 'PUT') {
    if (!requireManager(res, u)) return;
    const inc = db.incidents.find(x => x.id === p.split('/').pop()); if (!inc) return send(res, 404, { error: 'Incident not found.' });
    Object.assign(inc, pick(body, ['status', 'priority', 'description']), { updatedAt: now() }); audit(u, 'incident.update', inc.title); saveDb(); return send(res, 200, inc);
  }

  // SOS
  if (p === '/api/sos' && method === 'POST') {
    if (!requireOfficer(res, u)) return;
    const off = db.officers.find(o => o.id === u.officerId);
    const alert = { id: id('SOS'), officerId: u.officerId, siteId: body.siteId || (off ? off.siteId : null), latitude: numOrNull(body.latitude), longitude: numOrNull(body.longitude), status: 'Active', createdAt: now(), acknowledgedBy: null, acknowledgedAt: null, resolvedAt: null, resolutionNote: '' };
    db.sosAlerts.unshift(alert); notify('Emergency SOS', `SOS from ${u.name}`, 'sos', 'Supervisor', null); notify('Emergency SOS', `SOS from ${u.name}`, 'sos', 'Super Admin', null); audit(u, 'sos.create', alert.id); saveDb(); return send(res, 201, alert);
  }
  if (p.startsWith('/api/sos/') && method === 'PUT') {
    if (!requireManager(res, u)) return;
    const alert = db.sosAlerts.find(x => x.id === p.split('/').pop()); if (!alert) return send(res, 404, { error: 'SOS alert not found.' });
    if (body.status === 'Acknowledged') { alert.status = 'Acknowledged'; alert.acknowledgedBy = u.username; alert.acknowledgedAt = now(); }
    if (body.status === 'Resolved') { alert.status = 'Resolved'; alert.resolvedAt = now(); alert.resolutionNote = body.note || ''; }
    audit(u, 'sos.update', alert.id); saveDb(); return send(res, 200, alert);
  }

  // Users
  if (p === '/api/users' && method === 'POST') {
    if (!requireSuper(res, u)) return;
    try { const nu = createUser({ username: body.username, password: body.password, name: body.name, role: body.role, officerId: body.officerId || null, supervisorId: body.supervisorId || null }); audit(u, 'user.create', nu.username); saveDb(); return send(res, 201, publicUser(nu)); }
    catch (e) { return send(res, 400, { error: e.message }); }
  }
  if (p.startsWith('/api/users/') && method === 'PUT') {
    if (!requireSuper(res, u)) return;
    const target = db.users.find(x => x.id === p.split('/').pop()); if (!target) return send(res, 404, { error: 'User not found.' });
    if (body.password) { if (String(body.password).length < 6) return send(res, 400, { error: 'Password must be at least 6 characters.' }); target.passwordHash = hashPassword(String(body.password)); target.mustChangePassword = true; }
    if (body.active !== undefined) { if (target.id === u.id && !body.active) return send(res, 400, { error: 'You cannot deactivate your own account.' }); target.active = !!body.active; }
    if (body.role) target.role = normalizeRole(body.role);
    audit(u, 'user.update', target.username); saveDb(); return send(res, 200, publicUser(target));
  }
  if (p.startsWith('/api/users/') && method === 'DELETE') {
    if (!requireSuper(res, u)) return;
    const target = db.users.find(x => x.id === p.split('/').pop()); if (!target) return send(res, 404, { error: 'User not found.' });
    if (target.id === u.id) return send(res, 400, { error: 'You cannot delete your own account.' });
    target.active = false; audit(u, 'user.deactivate', target.username); saveDb(); return send(res, 200, { ok: true });
  }
  if (p === '/api/notifications/read' && method === 'POST') {
    db.notifications.forEach(n => { if (!n.userId || n.userId === u.id || n.role === normalizeRole(u.role)) n.read = true; });
    saveDb(); return send(res, 200, { ok: true });
  }
  if (p === '/api/reports' && method === 'GET') {
    if (!requireManager(res, u)) return;
    return send(res, 200, reportData(url.searchParams.get('period') || 'daily'));
  }
  if (p === '/api/reports.csv' && method === 'GET') {
    if (!requireManager(res, u)) return;
    res.setHeader('Content-Disposition', 'attachment; filename="smart-security-patrol-report.csv"');
    return send(res, 200, toCsv(reportData(url.searchParams.get('period') || 'daily')), 'text/csv');
  }
  return send(res, 404, { error: 'Not found.' });
}

function serveStatic(req, res, url) {
  let file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res, 404, 'Not found', 'text/plain');
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
  send(res, 200, fs.readFileSync(full, 'utf8'), types[path.extname(full)] || 'text/plain');
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  try { if (url.pathname.startsWith('/api/')) await api(req, res, url); else serveStatic(req, res, url); }
  catch (e) { console.error(e); send(res, 500, { error: 'Server error.' }); }
}).listen(PORT, HOST, () => console.log(`SMART SECURITY PATROL running at http://${HOST}:${PORT}`));
