// Sample Express API used to measure ThreatFlow's accuracy.
// Every security-relevant line is labelled in demo/eval/labels.json.
const express = require('express');
const child_process = require('child_process');
const crypto = require('crypto');
const mysql = require('mysql');

const app = express();
app.use(express.json());
const db = mysql.createConnection({ host: 'localhost', user: 'shop' });

app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.query.id, (err, rows) => res.json(rows));
});

app.get('/stats', (req, res) => {
  const table = 'orders'; // fixed internal constant
  db.query(`SELECT COUNT(*) AS n FROM ${table}`, (err, rows) => res.json(rows));
});

app.get('/ping', (req, res) => {
  child_process.exec('ping -c 1 ' + req.query.host, (err, out) => res.json({ out }));
});

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.post('/calc', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

function sessionFingerprint(userAgent) {
  return crypto.createHash('md5').update(userAgent).digest('hex');
}

function showBanner(el) {
  el.innerHTML = '<b>Winter sale!</b>'; // constant, safe
}

app.listen(3000);
module.exports = { sessionFingerprint, showBanner };
