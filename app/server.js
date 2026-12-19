'use strict';

// ⚠️ DELIBERATELY VULNERABLE. Lab only — the SIEM is the point; this app is the
// monitored "event source." It models TWO vulnerability classes:
//   1. Prototype pollution via an unsafe JSON merge (/profile, /admin).
//   2. A native-JSON-parser memory-corruption bug (/import) modeled on
//      CVE-2026-143945 — SIMULATED: the payload is benign bytes and nothing is
//      actually corrupted. We generate the TELEMETRY exploitation would produce
//      (anomalous input + a process crash/restart) so the SIEM can detect it.
//
// Every event is one ECS JSON line appended to LOG_FILE (synchronously, so the
// crash path never loses its final lines).

const express = require('express');
const fs = require('fs');

const LOG_FILE = process.env.LOG_FILE || '/logs/app.ndjson';
const PARSE_LIMIT = Number(process.env.PARSE_LIMIT || 1024); // "safe" parser input size
const BLOCKLIST_FILE = process.env.BLOCKLIST_FILE || '/blocklist/blocklist.txt';
const HARDENED = (process.env.HARDENED || 'false').toLowerCase() === 'true';
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const app = express();

// Automated containment: the SOAR responder writes attacker IPs to the
// blocklist; we drop their requests here, before any parsing or logic runs.
function isBlocked(ip) {
    try {
        return fs.readFileSync(BLOCKLIST_FILE, 'utf8')
            .split('\n').map((s) => s.trim()).filter(Boolean).includes(ip);
    } catch { return false; }
}
app.use((req, res, next) => {
    const ip = (req.ip || '').replace('::ffff:', '');
    if (!isBlocked(ip)) return next();
    res.status(403).json({ error: 'blocked', detail: 'source IP contained by automated response' });
    writeEvent({
        event: { kind: 'event', category: ['network'], type: ['denied'], action: 'connection-blocked', outcome: 'success' },
        source: { ip }, url: { path: req.path }, labels: { contained: 'true' },
        message: `blocked request from contained IP ${ip}`,
    });
});

app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf.toString('utf8'); } }));

// --- ECS writers ------------------------------------------------------------
function writeEvent(entry) {
    entry['@timestamp'] = new Date().toISOString();
    entry.ecs = { version: '8.11.0' };
    entry.service = entry.service || { name: 'vuln-profile-api', type: 'web' };
    fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n');
}

function logRequest(req, res, { action, outcome, labels = {} }) {
    const raw = req.rawBody || '';
    writeEvent({
        event: { kind: 'event', category: ['web'], type: ['access'], action, outcome },
        http: { request: { method: req.method, body: { content: raw, bytes: Buffer.byteLength(raw) } },
                response: { status_code: res.statusCode } },
        url: { path: req.path },
        source: { ip: (req.ip || '').replace('::ffff:', '') },
        user_agent: { original: req.get('user-agent') || '' },
        labels,
        message: `${req.method} ${req.path} -> ${res.statusCode}`,
    });
}

// --- Vuln #1: prototype pollution -------------------------------------------
function unsafeMerge(target, source) {
    for (const key in source) {
        if (HARDENED && DANGEROUS_KEYS.has(key)) continue; // THE FIX: skip prototype keys
        if (typeof source[key] === 'object' && source[key] !== null) {
            if (typeof target[key] !== 'object' || target[key] === null) target[key] = {};
            unsafeMerge(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

app.post('/profile', (req, res) => {
    const user = { name: 'guest', theme: 'light' };
    unsafeMerge(user, req.body);
    res.json({ ok: true, user });
    logRequest(req, res, { action: 'profile-update', outcome: 'success' });
});

app.get('/admin', (req, res) => {
    const ctx = {};
    const granted = ctx.isAdmin === true;
    if (granted) res.json({ access: 'GRANTED', flag: 'FLAG{prototype_pollution_pwned}' });
    else res.status(403).json({ access: 'DENIED' });
    logRequest(req, res, {
        action: 'admin-access',
        outcome: granted ? 'success' : 'failure',
        labels: { admin_access_granted: String(granted) },
    });
});

// --- Vuln #2: native JSON parser memory corruption (SIMULATED) --------------
// Models CVE-2026-143945: a crafted/oversized JSON body overwhelms a native
// parser and corrupts memory. Here, an oversized body makes us log the attempt
// and a crash event, then exit(1) so Docker restarts us. The restart surge is
// the detectable "crash loop." NO real exploit runs.
app.post('/import', (req, res) => {
    const bytes = Buffer.byteLength(req.rawBody || '');
    if (bytes > PARSE_LIMIT) {
        writeEvent({
            event: { kind: 'alert', category: ['intrusion_detection', 'web'], type: ['info'], action: 'json-parse', outcome: 'failure' },
            http: { request: { method: req.method, body: { bytes } } },
            url: { path: req.path },
            source: { ip: (req.ip || '').replace('::ffff:', '') },
            labels: { suspected_parser_exploit: 'true', cve: 'CVE-2026-143945-sim' },
            message: `oversized JSON body (${bytes} bytes) on /import — simulated native-parser crash`,
        });
        if (HARDENED) { // THE FIX: reject oversized input safely instead of crashing
            res.status(413).json({ error: 'payload too large', detail: 'oversized body rejected before parsing' });
            return;
        }
        writeEvent({
            event: { kind: 'event', category: ['process'], type: ['end'], action: 'process-crash', outcome: 'failure' },
            process: { exit_code: 1 },
            message: 'node process terminated abnormally while parsing JSON (simulated CVE-2026-143945)',
        });
        process.exit(1); // Docker restarts us -> observable crash loop
    }
    res.json({ ok: true, imported: true });
    logRequest(req, res, { action: 'json-import', outcome: 'success' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    // A boot event on every start; a surge of these = a crash/restart loop.
    writeEvent({
        event: { kind: 'event', category: ['process'], type: ['start'], action: 'service-start', outcome: 'success' },
        message: `vuln-profile-api started on :${PORT}`,
    });
    console.log(`vuln-profile-api on :${PORT}, logging ECS to ${LOG_FILE}`);
});
