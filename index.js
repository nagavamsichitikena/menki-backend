// index.js
const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors());

const PORT = process.env.PORT || 8080;

app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'Hello from Node.js on AWS!' });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});