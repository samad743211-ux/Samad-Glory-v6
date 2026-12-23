const http = require('node:http');
const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405); return res.end(JSON.stringify({error:'Method not allowed'}));
  }
  if (path === '/' || path === '/ping' || path === '/health') {
    res.writeHead(200); return res.end(JSON.stringify({app:'SAMAD GLORY V6',status:'online',ping:'OK'}));
  }
  res.writeHead(404); res.end(JSON.stringify({error:'Not found'}));
});
server.listen(process.env.PORT || 3000, '0.0.0.0');
