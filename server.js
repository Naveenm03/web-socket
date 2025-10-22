const http = require('http');
const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');

const PORT = process.env.PORT || 8080;
const COGNITO_REGION = 'ap-south-1';
const USER_POOL_ID = 'ap-south-1_j5mqi9RJv';
const APP_CLIENT_ID = 'p7k6lmovqo1jpigvd01dgepel';

const client = jwksClient({
  jwksUri: `https://cognito-idp.${COGNITO_REGION}.amazonaws.com/${USER_POOL_ID}/.well-known/jwks.json`
});

function getKey(header, callback) {
  client.getSigningKey(header.kid, (err, key) => {
    if (err) return callback(err);
    callback(null, key.getPublicKey());
  });
}

function verifyToken(token) {
  return new Promise((resolve, reject) => {
    jwt.verify(
      token,
      getKey,
      {
        audience: APP_CLIENT_ID,
        issuer: `https://cognito-idp.${COGNITO_REGION}.amazonaws.com/${USER_POOL_ID}`,
      },
      (err, decoded) => (err ? reject(err) : resolve(decoded))
    );
  });
}

const server = http.createServer();
const wss = new WebSocket.Server({ server });

wss.on('connection', (ws) => {
  let user = null;

  ws.on('message', async (msg) => {
    try {
      const data = JSON.parse(msg);
      if (data.type === 'auth' && data.token) {
        const decoded = await verifyToken(data.token);
        user = decoded.email || decoded['cognito:username'];
        ws.send(JSON.stringify({ type: 'auth_success', user }));
      } else if (data.type === 'message' && user) {
        const message = { type: 'message', user, text: data.text };
        wss.clients.forEach(c => {
          if (c.readyState === WebSocket.OPEN) c.send(JSON.stringify(message));
        });
      }
    } catch (err) {
      ws.send(JSON.stringify({ type: 'error', message: err.message }));
    }
  });
});

server.listen(PORT, () => console.log(`WebSocket running on port ${PORT}`));
