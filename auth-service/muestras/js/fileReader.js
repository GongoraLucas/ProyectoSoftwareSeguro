const fs = require('node:fs');
const path = require('node:path');

function readDocument(filename) {
  const location = path.join(__dirname, 'documents', filename);
  return fs.readFileSync(location, 'utf8');
}

module.exports = { readDocument };
