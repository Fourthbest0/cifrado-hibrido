const express = require('express');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding:  { type: 'spki',  format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

console.log('Par de llaves RSA generado.');

app.get('/api/public-key', (req, res) => {
  res.json({ publicKey });
});

app.post('/api/secure-message', (req, res) => {
  try {
    const { encryptedMessage, encryptedAESKey, iv } = req.body;

    if (!encryptedMessage || !encryptedAESKey || !iv) {
      return res.status(400).json({ error: 'Payload incompleto.' });
    }

    const aesKeyBuffer = crypto.privateDecrypt(
      { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      Buffer.from(encryptedAESKey, 'base64')
    );

    const ivBuffer = Buffer.from(iv, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-cbc', aesKeyBuffer, ivBuffer);
    const decryptedMsg = Buffer.concat([
      decipher.update(Buffer.from(encryptedMessage, 'base64')),
      decipher.final(),
    ]).toString('utf8');

    console.log('Mensaje descifrado:', decryptedMsg);

    res.json({ success: true, message: 'Mensaje recibido y descifrado con exito.' });
  } catch (err) {
    console.error('Error al descifrar:', err.message);
    res.status(500).json({ error: 'Error al descifrar el mensaje.' });
  }
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});