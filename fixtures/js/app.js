// Deliberately vulnerable samples for spar-action's own tests. Each line marked "expect:" must be found.
const cp = require('child_process');
const https = require('https');

function run(userInput, db, el) {
  eval(userInput); // expect: spar.js.eval-with-expression
  eval('1 + 1'); // fine: fixed string
  cp.exec(`ls ${userInput}`); // expect: spar.js.child-process-shell-injection
  cp.exec('ls -la'); // fine
  db.query('SELECT * FROM users WHERE id = ' + userInput); // expect: spar.js.sql-string-building
  db.query('SELECT * FROM users WHERE id = ?', [userInput]); // fine
  https.request({ host: 'x', rejectUnauthorized: false }); // expect: spar.js.tls-verification-disabled
  el.innerHTML = userInput; // expect: spar.js.inner-html-from-variable
  el.innerHTML = '<b>static</b>'; // fine
}

function page(url, id, el, html) {
  window.location.href = url; // expect: spar.js.navigate-to-variable
  window.open(url, '_blank', 'noopener,noreferrer'); // expect: spar.js.navigate-to-variable
  location.assign(`${url}?next=1`); // expect: spar.js.navigate-to-variable
  window.location.href = '/login'; // fine
  window.location.href = `/orders/${id}`; // fine: always on this site
  window.open('https://example.com/' + id); // fine
  window.location.href = window.location.pathname; // fine
  el.insertAdjacentHTML('beforeend', html); // expect: spar.js.html-from-variable
  el.insertAdjacentHTML('beforeend', DOMPurify.sanitize(html)); // fine
  document.write(html); // expect: spar.js.html-from-variable
  document.write('<p>hi</p>'); // fine
}
module.exports = { run };
