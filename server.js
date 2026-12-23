const express = require('express');
const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const db = new Database(path.join(__dirname, 'guardiancare.db'));

// ============ ADMIN AUTH & 30-MIN LOCK ============
const ADMIN_PASSWORD = 'Nsd@99';
const ADMIN_TOKEN = crypto.createHash('sha256').update(ADMIN_PASSWORD + 'gc-salt').digest('hex');
const LOCK_MINUTES = 30;

const isAdmin = (req) => (req.header('X-Admin-Token') || req.query.token || '') === ADMIN_TOKEN;
const requireAdmin = (req, res, next) => isAdmin(req) ? next() : res.status(403).json({ error: 'Admin access required' });

function parseTime(s) { return s ? new Date(s.replace(' ', 'T') + 'Z').getTime() : 0; }
function bookingMeta(b) {
  const created = parseTime(b.created_at);
  const elapsed = Date.now() - created;
  const locked = elapsed >= LOCK_MINUTES * 60 * 1000;
  const minsLeft = Math.max(0, Math.ceil((LOCK_MINUTES * 60 * 1000 - elapsed) / 60000));
  return { ...b, locked_for_non_admin: locked, minutes_left: minsLeft, lock_minutes: LOCK_MINUTES };
}

app.post('/api/admin/login', (req, res) => {
  const pw = String((req.body || {}).password || '').trim();
  if (pw !== ADMIN_PASSWORD) return res.status(401).json({ error: 'Invalid admin password' });
  res.json({ ok: true, token: ADMIN_TOKEN });
});

// ============ BANGLADESH AREAS (64 Districts + Major Thanas) ============
const AREAS = {
  // Dhaka City Thanas
  'dhanmondi':{lat:23.7461,lng:90.3742,city:'Dhaka'},'gulshan':{lat:23.7806,lng:90.4153,city:'Dhaka'},'banani':{lat:23.7936,lng:90.4043,city:'Dhaka'},
  'mirpur':{lat:23.8223,lng:90.3654,city:'Dhaka'},'uttara':{lat:23.8759,lng:90.3795,city:'Dhaka'},'motijheel':{lat:23.7287,lng:90.4177,city:'Dhaka'},
  'mohammadpur':{lat:23.7550,lng:90.3600,city:'Dhaka'},'bashundhara':{lat:23.8223,lng:90.4265,city:'Dhaka'},'badda':{lat:23.7806,lng:90.4265,city:'Dhaka'},
  'tejgaon':{lat:23.7639,lng:90.3960,city:'Dhaka'},'shyamoli':{lat:23.7746,lng:90.3645,city:'Dhaka'},'wari':{lat:23.7188,lng:90.4173,city:'Dhaka'},
  'old dhaka':{lat:23.7104,lng:90.4074,city:'Dhaka'},'khilgaon':{lat:23.7501,lng:90.4268,city:'Dhaka'},'rampura':{lat:23.7625,lng:90.4202,city:'Dhaka'},
  'cantonment':{lat:23.8223,lng:90.3989,city:'Dhaka'},'khilkhet':{lat:23.8298,lng:90.4216,city:'Dhaka'},'paltan':{lat:23.7326,lng:90.4148,city:'Dhaka'},
  'farmgate':{lat:23.7580,lng:90.3902,city:'Dhaka'},'demra':{lat:23.7167,lng:90.4833,city:'Dhaka'},'lalbagh':{lat:23.7189,lng:90.3886,city:'Dhaka'},
  'sutrapur':{lat:23.7100,lng:90.4200,city:'Dhaka'},'ramna':{lat:23.7375,lng:90.4044,city:'Dhaka'},'shahbag':{lat:23.7381,lng:90.3958,city:'Dhaka'},
  'kalabagan':{lat:23.7500,lng:90.3800,city:'Dhaka'},'adabor':{lat:23.7700,lng:90.3600,city:'Dhaka'},'kafrul':{lat:23.7900,lng:90.3900,city:'Dhaka'},
  'pallabi':{lat:23.8250,lng:90.3600,city:'Dhaka'},'vatara':{lat:23.8100,lng:90.4300,city:'Dhaka'},'jatrabari':{lat:23.7100,lng:90.4350,city:'Dhaka'},
  'hazaribagh':{lat:23.7300,lng:90.3700,city:'Dhaka'},'savar':{lat:23.8583,lng:90.2667,city:'Dhaka'},'keraniganj':{lat:23.6833,lng:90.3500,city:'Dhaka'},
  // All 64 District HQ + key towns
  'dhaka':{lat:23.8103,lng:90.4125,city:'Dhaka'},'gazipur':{lat:23.9999,lng:90.4203,city:'Gazipur'},'tongi':{lat:23.8900,lng:90.4000,city:'Gazipur'},
  'kaliakair':{lat:24.0700,lng:90.3700,city:'Gazipur'},'kapasia':{lat:24.1700,lng:90.5700,city:'Gazipur'},'sreepur':{lat:24.2000,lng:90.4700,city:'Gazipur'},
  'narayanganj':{lat:23.6238,lng:90.4998,city:'Narayanganj'},'rupganj':{lat:23.8200,lng:90.5300,city:'Narayanganj'},'sonargaon':{lat:23.6400,lng:90.6000,city:'Narayanganj'},
  'siddhirganj':{lat:23.6800,lng:90.5100,city:'Narayanganj'},'narsingdi':{lat:23.9236,lng:90.7150,city:'Narsingdi'},'palash':{lat:23.9500,lng:90.6500,city:'Narsingdi'},
  'shibpur':{lat:23.8800,lng:90.7300,city:'Narsingdi'},'manikganj':{lat:23.8617,lng:90.0003,city:'Manikganj'},'singair':{lat:23.8000,lng:90.1500,city:'Manikganj'},
  'munshiganj':{lat:23.5422,lng:90.5305,city:'Munshiganj'},'sreenagar':{lat:23.5500,lng:90.4500,city:'Munshiganj'},'kishoreganj':{lat:24.4449,lng:90.7766,city:'Kishoreganj'},
  'bhairab':{lat:24.0500,lng:90.9800,city:'Kishoreganj'},'tangail':{lat:24.2513,lng:89.9167,city:'Tangail'},'mirzapur':{lat:24.1000,lng:90.1000,city:'Tangail'},
  'madhupur':{lat:24.2500,lng:90.0500,city:'Tangail'},'faridpur':{lat:23.6070,lng:89.8429,city:'Faridpur'},'bhanga':{lat:23.3800,lng:89.9800,city:'Faridpur'},
  'gopalganj':{lat:23.0051,lng:89.8266,city:'Gopalganj'},'tungipara':{lat:22.9000,lng:89.9000,city:'Gopalganj'},'madaripur':{lat:23.1641,lng:90.1897,city:'Madaripur'},
  'shariatpur':{lat:23.2423,lng:90.4348,city:'Shariatpur'},'naria':{lat:23.3000,lng:90.4500,city:'Shariatpur'},
  // Chattogram Division
  'chattogram':{lat:22.3569,lng:91.7832,city:'Chattogram'},'chittagong':{lat:22.3569,lng:91.7832,city:'Chattogram'},'agrabad':{lat:22.3268,lng:91.8025,city:'Chattogram'},
  'halishahar':{lat:22.3300,lng:91.7800,city:'Chattogram'},'panchlaish':{lat:22.3614,lng:91.8330,city:'Chattogram'},'chawkbazar':{lat:22.3389,lng:91.8356,city:'Chattogram'},
  'pahartali':{lat:22.3500,lng:91.8000,city:'Chattogram'},'khulshi':{lat:22.3600,lng:91.8100,city:'Chattogram'},'patenga':{lat:22.2400,lng:91.7900,city:'Chattogram'},
  'hathazari':{lat:22.5000,lng:91.8000,city:'Chattogram'},'sitakunda':{lat:22.6200,lng:91.6600,city:'Chattogram'},'mirsharai':{lat:22.7700,lng:91.5700,city:'Chattogram'},
  'coxs bazar':{lat:21.4272,lng:92.0058,city:"Cox's Bazar"},'cox\'s bazar':{lat:21.4272,lng:92.0058,city:"Cox's Bazar"},'chakaria':{lat:21.7800,lng:92.0800,city:"Cox's Bazar"},
  'teknaf':{lat:20.8600,lng:92.3000,city:"Cox's Bazar"},'ramu':{lat:21.4500,lng:92.1000,city:"Cox's Bazar"},'noakhali':{lat:22.8696,lng:91.0995,city:'Noakhali'},
  'maijdee':{lat:22.8700,lng:91.1000,city:'Noakhali'},'begumganj':{lat:22.9400,lng:91.1000,city:'Noakhali'},'feni':{lat:23.0159,lng:91.3976,city:'Feni'},
  'cumilla':{lat:23.4607,lng:91.1809,city:'Cumilla'},'comilla':{lat:23.4607,lng:91.1809,city:'Cumilla'},'laksam':{lat:23.2300,lng:91.1300,city:'Cumilla'},
  'chandpur':{lat:23.2333,lng:90.6667,city:'Chandpur'},'brahmanbaria':{lat:23.9571,lng:91.1115,city:'Brahmanbaria'},'lakshmipur':{lat:22.9447,lng:90.8282,city:'Lakshmipur'},
  'rangamati':{lat:22.7324,lng:92.2985,city:'Rangamati'},'bandarban':{lat:22.1953,lng:92.2184,city:'Bandarban'},'khagrachhari':{lat:23.1193,lng:91.9847,city:'Khagrachhari'},
  // Sylhet Division
  'sylhet':{lat:24.8949,lng:91.8687,city:'Sylhet'},'zindabazar':{lat:24.8949,lng:91.8687,city:'Sylhet'},'ambarkhana':{lat:24.9090,lng:91.8700,city:'Sylhet'},
  'beanibazar':{lat:24.8200,lng:92.0500,city:'Sylhet'},'golapganj':{lat:24.8500,lng:92.0000,city:'Sylhet'},'moulvibazar':{lat:24.4829,lng:91.7774,city:'Moulvibazar'},
  'sreemangal':{lat:24.3065,lng:91.7296,city:'Moulvibazar'},'habiganj':{lat:24.3745,lng:91.4155,city:'Habiganj'},'sunamganj':{lat:25.0658,lng:91.3950,city:'Sunamganj'},
  'chhatak':{lat:25.0300,lng:91.6700,city:'Sunamganj'},
  // Rajshahi Division
  'rajshahi':{lat:24.3745,lng:88.6042,city:'Rajshahi'},'shaheb bazar':{lat:24.3636,lng:88.6241,city:'Rajshahi'},'uposhohor':{lat:24.3745,lng:88.6039,city:'Rajshahi'},
  'bogura':{lat:24.8465,lng:89.3773,city:'Bogura'},'bogra':{lat:24.8465,lng:89.3773,city:'Bogura'},'sherpur':{lat:25.0205,lng:90.0153,city:'Sherpur'},
  'pabna':{lat:24.0064,lng:89.2372,city:'Pabna'},'ishwardi':{lat:24.1300,lng:89.0700,city:'Pabna'},'natore':{lat:24.4206,lng:89.0003,city:'Natore'},
  'sirajganj':{lat:24.4534,lng:89.7007,city:'Sirajganj'},'shahjadpur':{lat:24.1800,lng:89.6000,city:'Sirajganj'},'joypurhat':{lat:25.0947,lng:89.0227,city:'Joypurhat'},
  'naogaon':{lat:24.7936,lng:88.9318,city:'Naogaon'},'chapainawabganj':{lat:24.5965,lng:88.2775,city:'Chapainawabganj'},'nababganj':{lat:24.5965,lng:88.2775,city:'Chapainawabganj'},
  // Khulna Division
  'khulna':{lat:22.8456,lng:89.5403,city:'Khulna'},'khalishpur':{lat:22.8280,lng:89.5493,city:'Khulna'},'sonadanga':{lat:22.8170,lng:89.5400,city:'Khulna'},
  'jashore':{lat:23.1664,lng:89.2081,city:'Jashore'},'jessore':{lat:23.1664,lng:89.2081,city:'Jashore'},'jhenaidah':{lat:23.5448,lng:89.1539,city:'Jhenaidah'},
  'satkhira':{lat:22.7185,lng:89.0705,city:'Satkhira'},'bagerhat':{lat:22.6516,lng:89.7859,city:'Bagerhat'},'mongla':{lat:22.4800,lng:89.6000,city:'Bagerhat'},
  'kushtia':{lat:23.9013,lng:89.1206,city:'Kushtia'},'magura':{lat:23.4855,lng:89.4198,city:'Magura'},'narail':{lat:23.1725,lng:89.5127,city:'Narail'},
  'meherpur':{lat:23.7622,lng:88.6318,city:'Meherpur'},'chuadanga':{lat:23.6402,lng:88.8418,city:'Chuadanga'},
  // Barishal Division
  'barishal':{lat:22.7010,lng:90.3535,city:'Barishal'},'barisal':{lat:22.7010,lng:90.3535,city:'Barishal'},'patuakhali':{lat:22.3596,lng:90.3299,city:'Patuakhali'},
  'barguna':{lat:22.1500,lng:90.1266,city:'Barguna'},'bhola':{lat:22.6859,lng:90.6482,city:'Bhola'},'pirojpur':{lat:22.5841,lng:89.9720,city:'Pirojpur'},
  'jhalokati':{lat:22.6406,lng:90.1987,city:'Jhalokati'},
  // Rangpur Division
  'rangpur':{lat:25.7439,lng:89.2752,city:'Rangpur'},'dinajpur':{lat:25.6217,lng:88.6354,city:'Dinajpur'},'gaibandha':{lat:25.3288,lng:89.5286,city:'Gaibandha'},
  'kurigram':{lat:25.8074,lng:89.6295,city:'Kurigram'},'lalmonirhat':{lat:25.9923,lng:89.2847,city:'Lalmonirhat'},'nilphamari':{lat:25.9317,lng:88.8560,city:'Nilphamari'},
  'saidpur':{lat:25.7777,lng:88.8917,city:'Nilphamari'},'panchagarh':{lat:26.3411,lng:88.5542,city:'Panchagarh'},'thakurgaon':{lat:26.0337,lng:88.4616,city:'Thakurgaon'},
  // Mymensingh Division
  'mymensingh':{lat:24.7471,lng:90.4203,city:'Mymensingh'},'bhaluka':{lat:24.3800,lng:90.3800,city:'Mymensingh'},'trishal':{lat:24.5800,lng:90.4000,city:'Mymensingh'},
  'jamalpur':{lat:24.9375,lng:89.9372,city:'Jamalpur'},'netrokona':{lat:24.8103,lng:90.7279,city:'Netrokona'}
};

function resolveLocation(text) {
  if (!text) return null;
  const k = text.toLowerCase().trim();
  if (AREAS[k]) return AREAS[k];
  const sorted = Object.entries(AREAS).sort((a,b) => b[0].length - a[0].length);
  for (const [key, val] of sorted) if (k.includes(key)) return val;
  return null;
}
const splitList = s => (s || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const titleCase = s => s.split(' ').map(w => w[0].toUpperCase() + w.slice(1)).join(' ');

// ============ DB SCHEMA ============
db.exec(`
  CREATE TABLE IF NOT EXISTS elders (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, age INTEGER, location TEXT,
    care_needs TEXT, languages TEXT, preferred_hours TEXT, emergency_contact TEXT, emergency_phone TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS caregivers (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, location TEXT, skills TEXT, languages TEXT,
    hourly_rate REAL, availability TEXT, verified INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT, caregiver_id INTEGER NOT NULL, elder_id INTEGER NOT NULL,
    rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5), comment TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS bookings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, elder_id INTEGER NOT NULL, caregiver_id INTEGER NOT NULL,
    booking_date TEXT NOT NULL, notes TEXT,
    status TEXT DEFAULT 'pending' CHECK(status IN ('pending','confirmed','rejected','completed')),
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT, elder_id INTEGER NOT NULL, caregiver_id INTEGER NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(elder_id, caregiver_id)
  );
`);

// ============ AI ENGINE (7-FACTOR) ============
const WEIGHTS = { distance:0.20, skills:0.25, languages:0.10, rate:0.10, availability:0.10, verified:0.10, rating:0.15 };

function haversineKm(a, b) {
  const R = 6371, dLat = (b.lat - a.lat) * Math.PI / 180, dLng = (b.lng - a.lng) * Math.PI / 180;
  const s = Math.sin(dLat/2)**2 + Math.cos(a.lat*Math.PI/180)*Math.cos(b.lat*Math.PI/180)*Math.sin(dLng/2)**2;
  return 2 * R * Math.asin(Math.sqrt(s));
}

function getRatingsMap() {
  const rows = db.prepare(`SELECT caregiver_id, AVG(rating) avg_rating, COUNT(*) count FROM reviews GROUP BY caregiver_id`).all();
  return Object.fromEntries(rows.map(r => [r.caregiver_id, r]));
}

function scoreCaregiver(elder, cg, ratingInfo = {}) {
  const needs = splitList(elder.care_needs), skills = splitList(cg.skills);
  const eLangs = splitList(elder.languages), cLangs = splitList(cg.languages);
  const eLoc = resolveLocation(elder.location), cLoc = resolveLocation(cg.location);

  let km = null, distScore = 0.3, distLabel = '📍 preferred location not recognized';
  if (eLoc && cLoc) {
    km = haversineKm(eLoc, cLoc);
    distScore = Math.max(0, 1 - km / 20);
    if (km <= 3) distLabel = `📍 very close to preferred location (${km.toFixed(1)}km)`;
    else if (km <= 10) distLabel = `📍 nearby preferred location (${km.toFixed(1)}km)`;
    else if (km <= 20) distLabel = `📍 ${km.toFixed(0)}km from preferred location`;
    else distLabel = `📍 far from preferred location (${km.toFixed(0)}km)`;
  }

  const skillHits = needs.filter(n => skills.includes(n)).length;
  const skillScore = needs.length ? skillHits / needs.length : 0.5;
  const langHits = eLangs.filter(l => cLangs.includes(l)).length;
  const langScore = eLangs.length ? langHits / eLangs.length : 0.5;
  const rateScore = cg.hourly_rate == null ? 0.5 : Math.max(0, 1 - cg.hourly_rate / 100);
  const availScore = (!elder.preferred_hours || !cg.availability) ? 0.5
    : (elder.preferred_hours.toLowerCase() === cg.availability.toLowerCase() ? 1 : 0.3);
  const verScore = cg.verified ? 1 : 0;

  let ratingScore = 0.5, ratingLabel = null;
  if (ratingInfo.avgRating != null) {
    const raw = (ratingInfo.avgRating - 1) / 4;
    const conf = Math.min(1, (ratingInfo.count || 0) / 5);
    ratingScore = 0.5 + (raw - 0.5) * conf;
    ratingLabel = `⭐ ${ratingInfo.avgRating.toFixed(1)}/5 (${ratingInfo.count} review${ratingInfo.count===1?'':'s'})`;
  }

  const total = distScore*WEIGHTS.distance + skillScore*WEIGHTS.skills + langScore*WEIGHTS.languages
    + rateScore*WEIGHTS.rate + availScore*WEIGHTS.availability + verScore*WEIGHTS.verified + ratingScore*WEIGHTS.rating;

  const reasons = [distLabel];
  if (needs.length && skillHits === needs.length) reasons.push(`🎯 all ${needs.length} skills matched`);
  else if (skillHits > 0) reasons.push(`🎯 ${skillHits}/${needs.length} skills matched`);
  if (eLangs.length && langHits > 0) reasons.push(`🗣 speaks ${langHits}/${eLangs.length} language(s)`);
  if (cg.verified) reasons.push('✓ verified credentials');
  if (availScore === 1) reasons.push('⏰ available at preferred time');
  if (cg.hourly_rate != null && cg.hourly_rate <= 50) reasons.push(`💰 affordable (${cg.hourly_rate} BDT/hr)`);
  if (ratingLabel) reasons.push(ratingLabel);

  return {
    caregiverId: cg.id, caregiverName: cg.name, caregiverLocation: cg.location || '—',
    score: Math.round(total * 100), distanceKm: km != null ? Math.round(km * 10) / 10 : null,
    avgRating: ratingInfo.avgRating ?? null, ratingCount: ratingInfo.count ?? 0,
    breakdown: {
      distance: Math.round(distScore*100), skills: Math.round(skillScore*100), languages: Math.round(langScore*100),
      rate: Math.round(rateScore*100), availability: Math.round(availScore*100), verified: Math.round(verScore*100), rating: Math.round(ratingScore*100)
    },
    reasoning: reasons
  };
}

// ============ ROUTES ============
app.get('/api/areas', (_req, res) => {
  res.json(Object.entries(AREAS).map(([k, v]) => ({ name: titleCase(k), city: v.city })).sort((a,b) => a.name.localeCompare(b.name)));
});

// ELDERS — Public self-registration; Admin edit/delete
app.get('/api/elders', (_req, res) => res.json(db.prepare('SELECT * FROM elders ORDER BY id DESC').all()));
app.post('/api/elders', (req, res) => {
  const { name, age, location, care_needs, languages, preferred_hours, emergency_contact, emergency_phone } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  if (!location?.trim()) return res.status(400).json({ error: 'Preferred location required' });
  const info = db.prepare(`INSERT INTO elders (name, age, location, care_needs, languages, preferred_hours, emergency_contact, emergency_phone) VALUES (?,?,?,?,?,?,?,?)`)
    .run(name.trim(), age || null, location.trim(), care_needs || '', languages || '', preferred_hours || '', emergency_contact || '', emergency_phone || '');
  res.json(db.prepare('SELECT * FROM elders WHERE id = ?').get(info.lastInsertRowid));
});
app.put('/api/elders/:id', requireAdmin, (req, res) => {
  const e = db.prepare('SELECT * FROM elders WHERE id = ?').get(req.params.id);
  if (!e) return res.status(404).json({ error: 'Elder not found' });
  const { name, age, location, care_needs, languages, preferred_hours, emergency_contact, emergency_phone } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  db.prepare(`UPDATE elders SET name=?, age=?, location=?, care_needs=?, languages=?, preferred_hours=?, emergency_contact=?, emergency_phone=? WHERE id=?`)
    .run(name.trim(), age || null, (location||'').trim(), care_needs||'', languages||'', preferred_hours||'', emergency_contact||'', emergency_phone||'', req.params.id);
  res.json(db.prepare('SELECT * FROM elders WHERE id = ?').get(req.params.id));
});
app.delete('/api/elders/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM elders WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// CAREGIVERS — Public self-registration; Admin edit/delete
app.get('/api/caregivers', (_req, res) => {
  const ratings = getRatingsMap();
  const list = db.prepare('SELECT * FROM caregivers ORDER BY id DESC').all();
  res.json(list.map(c => ({ ...c, avg_rating: ratings[c.id]?.avg_rating ?? null, rating_count: ratings[c.id]?.count ?? 0 })));
});
app.get('/api/caregivers/search', (req, res) => {
  const { q, skill, location, min_rating } = req.query;
  const ratings = getRatingsMap();
  let list = db.prepare('SELECT * FROM caregivers').all();
  if (skill) list = list.filter(c => splitList(c.skills).includes(skill.toLowerCase()));
  if (location) list = list.filter(c => (c.location||'').toLowerCase().includes(location.toLowerCase()));
  if (min_rating) list = list.filter(c => (ratings[c.id]?.avg_rating ?? 0) >= Number(min_rating));
  if (q) {
    const t = q.toLowerCase();
    list = list.filter(c => c.name.toLowerCase().includes(t) || (c.skills||'').toLowerCase().includes(t) || (c.location||'').toLowerCase().includes(t));
  }
  res.json(list.map(c => ({ ...c, avg_rating: ratings[c.id]?.avg_rating ?? null, rating_count: ratings[c.id]?.count ?? 0 })));
});
app.post('/api/caregivers', (req, res) => {
  const { name, location, skills, languages, hourly_rate, availability, verified } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  if (!location?.trim()) return res.status(400).json({ error: 'Location required' });
  const info = db.prepare(`INSERT INTO caregivers (name, location, skills, languages, hourly_rate, availability, verified) VALUES (?,?,?,?,?,?,?)`)
    .run(name.trim(), location.trim(), skills || '', languages || '', hourly_rate || null, availability || '', verified ? 1 : 0);
  res.json(db.prepare('SELECT * FROM caregivers WHERE id = ?').get(info.lastInsertRowid));
});
app.put('/api/caregivers/:id', requireAdmin, (req, res) => {
  const c = db.prepare('SELECT * FROM caregivers WHERE id = ?').get(req.params.id);
  if (!c) return res.status(404).json({ error: 'Caregiver not found' });
  const { name, location, skills, languages, hourly_rate, availability, verified } = req.body;
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  db.prepare(`UPDATE caregivers SET name=?, location=?, skills=?, languages=?, hourly_rate=?, availability=?, verified=? WHERE id=?`)
    .run(name.trim(), (location||'').trim(), skills||'', languages||'', hourly_rate||null, availability||'', verified?1:0, req.params.id);
  res.json(db.prepare('SELECT * FROM caregivers WHERE id = ?').get(req.params.id));
});
app.delete('/api/caregivers/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM caregivers WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// REVIEWS
app.post('/api/reviews', (req, res) => {
  const { caregiver_id, elder_id, rating, comment } = req.body;
  if (!caregiver_id || !elder_id || !rating) return res.status(400).json({ error: 'Missing fields' });
  if (rating < 1 || rating > 5) return res.status(400).json({ error: 'Rating must be 1-5' });
  const info = db.prepare(`INSERT INTO reviews (caregiver_id, elder_id, rating, comment) VALUES (?,?,?,?)`)
    .run(caregiver_id, elder_id, rating, comment || '');
  res.json(db.prepare('SELECT * FROM reviews WHERE id = ?').get(info.lastInsertRowid));
});
app.get('/api/caregivers/:id/reviews', (req, res) => {
  const rows = db.prepare(`SELECT r.*, e.name elder_name FROM reviews r JOIN elders e ON e.id = r.elder_id WHERE r.caregiver_id = ? ORDER BY r.created_at DESC`).all(req.params.id);
  const avg = rows.length ? rows.reduce((s,r) => s+r.rating, 0)/rows.length : null;
  res.json({ reviews: rows, avg_rating: avg, count: rows.length });
});

// BOOKINGS — 30-min caregiver window, then Admin only
app.post('/api/bookings', (req, res) => {
  const { elder_id, caregiver_id, booking_date, notes } = req.body;
  if (!elder_id || !caregiver_id || !booking_date) return res.status(400).json({ error: 'Missing fields' });
  const info = db.prepare(`INSERT INTO bookings (elder_id, caregiver_id, booking_date, notes) VALUES (?,?,?,?)`)
    .run(elder_id, caregiver_id, booking_date, notes || '');
  res.json(bookingMeta(db.prepare('SELECT * FROM bookings WHERE id = ?').get(info.lastInsertRowid)));
});

app.get('/api/bookings', (req, res) => {
  const { elder_id, caregiver_id, status } = req.query;
  let q = `SELECT b.*, e.name elder_name, e.location elder_location, e.emergency_contact, e.emergency_phone,
                  c.name caregiver_name, c.location caregiver_location, c.hourly_rate caregiver_rate
           FROM bookings b JOIN elders e ON e.id=b.elder_id JOIN caregivers c ON c.id=b.caregiver_id WHERE 1=1`;
  const p = [];
  if (elder_id) { q += ' AND b.elder_id=?'; p.push(elder_id); }
  if (caregiver_id) { q += ' AND b.caregiver_id=?'; p.push(caregiver_id); }
  if (status) { q += ' AND b.status=?'; p.push(status); }
  q += ' ORDER BY b.created_at DESC';
  res.json(db.prepare(q).all(...p).map(bookingMeta));
});

app.put('/api/bookings/:id/status', (req, res) => {
  const b = db.prepare('SELECT * FROM bookings WHERE id = ?').get(req.params.id);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  const meta = bookingMeta(b);
  if (!isAdmin(req) && meta.locked_for_non_admin) {
    return res.status(403).json({ error: '30-minute window expired. Only Admin can control booked information now.' });
  }
  const { status } = req.body;
  if (!['pending','confirmed','rejected','completed'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
  db.prepare('UPDATE bookings SET status = ? WHERE id = ?').run(status, req.params.id);
  res.json(bookingMeta(db.prepare('SELECT * FROM bookings WHERE id = ?').get(req.params.id)));
});

app.put('/api/bookings/:id', requireAdmin, (req, res) => {
  const b = db.prepare('SELECT * FROM bookings WHERE id = ?').get(req.params.id);
  if (!b) return res.status(404).json({ error: 'Booking not found' });
  const { booking_date, notes, status, caregiver_id, elder_id } = req.body;
  const valid = ['pending','confirmed','rejected','completed'];
  db.prepare(`UPDATE bookings SET booking_date=?, notes=?, status=?, caregiver_id=?, elder_id=? WHERE id=?`)
    .run(
      booking_date || b.booking_date,
      notes !== undefined ? notes : b.notes,
      valid.includes(status) ? status : b.status,
      caregiver_id || b.caregiver_id,
      elder_id || b.elder_id,
      req.params.id
    );
  res.json(bookingMeta(db.prepare('SELECT * FROM bookings WHERE id = ?').get(req.params.id)));
});

// FAVORITES
app.post('/api/favorites/toggle', (req, res) => {
  const { elder_id, caregiver_id } = req.body;
  if (!elder_id || !caregiver_id) return res.status(400).json({ error: 'Missing IDs' });
  const ex = db.prepare('SELECT id FROM favorites WHERE elder_id=? AND caregiver_id=?').get(elder_id, caregiver_id);
  if (ex) { db.prepare('DELETE FROM favorites WHERE id=?').run(ex.id); return res.json({ favorited: false }); }
  db.prepare('INSERT INTO favorites (elder_id, caregiver_id) VALUES (?,?)').run(elder_id, caregiver_id);
  res.json({ favorited: true });
});
app.get('/api/favorites/:elderId', (req, res) => {
  res.json(db.prepare(`SELECT f.*, c.name caregiver_name, c.location caregiver_location, c.skills, c.hourly_rate, c.verified
                       FROM favorites f JOIN caregivers c ON c.id=f.caregiver_id WHERE f.elder_id=? ORDER BY f.created_at DESC`).all(req.params.elderId));
});

// MATCHING & CSV
app.get('/api/match/:elderId', (req, res) => {
  const elder = db.prepare('SELECT * FROM elders WHERE id = ?').get(req.params.elderId);
  if (!elder) return res.status(404).json({ error: 'Elder not found' });
  const caregivers = db.prepare('SELECT * FROM caregivers').all();
  const ratings = getRatingsMap();
  const matches = caregivers.map(cg => scoreCaregiver(elder, cg, { avgRating: ratings[cg.id]?.avg_rating, count: ratings[cg.id]?.count || 0 })).sort((a,b) => b.score - a.score);
  res.json({ elder, matches });
});

app.get('/api/match/:elderId/export', (req, res) => {
  const elder = db.prepare('SELECT * FROM elders WHERE id = ?').get(req.params.elderId);
  if (!elder) return res.status(404).json({ error: 'Elder not found' });
  const caregivers = db.prepare('SELECT * FROM caregivers').all();
  const ratings = getRatingsMap();
  const matches = caregivers.map(cg => scoreCaregiver(elder, cg, { avgRating: ratings[cg.id]?.avg_rating, count: ratings[cg.id]?.count || 0 })).sort((a,b) => b.score - a.score);
  const escCsv = s => { const str = String(s ?? ''); return /[",\n]/.test(str) ? '"' + str.replace(/"/g,'""') + '"' : str; };
  const header = 'Rank,Caregiver,Location,Score,Distance_km,Skills,Languages,Rate,Availability,Verified,Rating\n';
  const rows = matches.map((m,i) => [i+1, m.caregiverName, m.caregiverLocation, m.score, m.distanceKm ?? 'N/A', m.breakdown.skills, m.breakdown.languages, m.breakdown.rate, m.breakdown.availability, m.breakdown.verified, m.breakdown.rating].map(escCsv).join(',')).join('\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="guardiancare-matches-${elder.name.replace(/\s+/g,'-')}.csv"`);
  res.send(header + rows);
});

// STATS & ADMIN DASHBOARD
app.get('/api/stats', (_req, res) => {
  res.json({
    elders: db.prepare('SELECT COUNT(*) c FROM elders').get().c,
    caregivers: db.prepare('SELECT COUNT(*) c FROM caregivers').get().c,
    bookings: db.prepare('SELECT COUNT(*) c FROM bookings').get().c,
    reviews: db.prepare('SELECT COUNT(*) c FROM reviews').get().c,
    favorites: db.prepare('SELECT COUNT(*) c FROM favorites').get().c
  });
});

app.get('/api/admin/dashboard', (_req, res) => {
  const stats = {
    elders: db.prepare('SELECT COUNT(*) c FROM elders').get().c,
    caregivers: db.prepare('SELECT COUNT(*) c FROM caregivers').get().c,
    bookings: db.prepare('SELECT COUNT(*) c FROM bookings').get().c,
    reviews: db.prepare('SELECT COUNT(*) c FROM reviews').get().c,
    pending: db.prepare("SELECT COUNT(*) c FROM bookings WHERE status='pending'").get().c,
    completed: db.prepare("SELECT COUNT(*) c FROM bookings WHERE status='completed'").get().c,
    avg_rating: db.prepare('SELECT AVG(rating) a FROM reviews').get().a || 0
  };
  const top_caregivers = db.prepare(`
    SELECT c.id, c.name, c.location, c.verified, c.hourly_rate, COALESCE(AVG(r.rating),0) avg_rating, COUNT(r.id) rating_count,
           (SELECT COUNT(*) FROM bookings b WHERE b.caregiver_id=c.id) booking_count
    FROM caregivers c LEFT JOIN reviews r ON r.caregiver_id=c.id GROUP BY c.id ORDER BY avg_rating DESC, rating_count DESC LIMIT 5`).all();
  const recent_bookings = db.prepare(`
    SELECT b.*, e.name elder_name, c.name caregiver_name FROM bookings b
    JOIN elders e ON e.id=b.elder_id JOIN caregivers c ON c.id=b.caregiver_id ORDER BY b.created_at DESC LIMIT 10`).all().map(bookingMeta);
  const recent_reviews = db.prepare(`
    SELECT r.*, c.name caregiver_name, e.name elder_name FROM reviews r
    JOIN caregivers c ON c.id=r.caregiver_id JOIN elders e ON e.id=r.elder_id ORDER BY r.created_at DESC LIMIT 10`).all();
  res.json({ stats, top_caregivers, recent_bookings, recent_reviews });
});

// SEED (45–60 BDT)
if (db.prepare('SELECT COUNT(*) c FROM caregivers').get().c === 0) {
  const s = db.prepare(`INSERT INTO caregivers (name, location, skills, languages, hourly_rate, availability, verified) VALUES (?,?,?,?,?,?,?)`);
  s.run('Fatima Khan','Dhanmondi','dementia,mobility,nursing','bn,en',45,'morning',1);
  s.run('Ayesha Rahman','Mohammadpur','mobility,physio','bn',55,'evening',0);
  s.run('Karim Uddin','Uttara','physio,dementia','en',50,'afternoon',1);
  s.run('Nasrin Akter','Dhanmondi','nursing,mobility','bn,en',60,'morning',1);
  console.log('✓ Seeded 4 caregivers (45–60 BDT/hr)');
}

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`✓ GuardianCare v2.1 running → http://localhost:${PORT}`);
});