// Deliberately vulnerable. Test fixture for secagent only.
const express = require('express');
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const app = express();
app.use(express.json());

app.get('/ping', (req, res) => {
  const host = req.query.host || '';
  res.send(execSync(`echo pinging ${host}`, { shell: '/bin/sh' }).toString());   // command injection
});
app.get('/greet', (req, res) => {
  res.send(`<h1>Hello ${req.query.name || ''}</h1>`);                            // reflected XSS
});
app.get('/file', (req, res) => {
  try { res.type('text').send(fs.readFileSync(path.join('/app/docs', String(req.query.name || '')), 'utf8')); }  // path traversal
  catch (e) { res.status(404).send('not found'); }
});
app.post('/echo', (req, res) => {
  const { text } = req.body || {};
  res.json({ message: String(text || '').slice(0, 100) });                        // safe
});
app.get('/health', (req, res) => res.send('ok'));
app.listen(8000, '0.0.0.0');
