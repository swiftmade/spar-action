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
module.exports = { run };
