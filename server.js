// server.js

// Importa os módulos necessários
const express = require('express');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(express.json()); // Permite que a API entenda requisições com JSON

const TOKEN_SECRET = process.env.TOKEN_SECRET;

// Exemplo de um usuário (em um projeto real, você buscaria isso em um banco de dados)
const USUARIO_TESTE = {
  id: 1,
  username: 'usuario123',
  password: 'senhaSegura123'
};

// --- Rota de Login (POST /login) ---
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // 1. Verifica as credenciais do usuário
  if (username === USUARIO_TESTE.username && password === USUARIO_TESTE.password) {
    // 2. Cria o payload (a "carga útil") para o JWT
    const payload = { id: USUARIO_TESTE.id, username: USUARIO_TESTE.username };

    // 3. Gera o JWT
    // O token é assinado com o payload e a chave secreta
    const token = jwt.sign(payload, TOKEN_SECRET, { expiresIn: '1h' }); // Expira em 1 hora

    // 4. Retorna o token ao cliente
    return res.json({ token });
  }

  // Se as credenciais estiverem incorretas
  return res.status(401).json({ message: 'Credenciais inválidas' });
});

// --- Middleware para verificar o token (função intermediária) ---
function verifyToken(req, res, next) {
  // 1. Pega o token do cabeçalho de autorização
  const authHeader = req.headers['authorization'];
  // O formato é "Bearer TOKEN_AQUI", então pegamos a segunda parte
  const token = authHeader && authHeader.split(' ')[1];

  // 2. Se não houver token, retorna um erro de não autorizado
  if (!token) {
    return res.status(401).json({ message: 'Acesso negado. Token não fornecido.' });
  }

  // 3. Verifica se o token é válido
  jwt.verify(token, TOKEN_SECRET, (err, user) => {
    // Se houver um erro (token inválido ou expirado)
    if (err) {
      return res.status(403).json({ message: 'Token inválido ou expirado.' });
    }

    // Se o token for válido, guarda a informação do usuário na requisição
    req.user = user;
    next(); // Continua para a próxima função (o endpoint protegido)
  });
}

// --- Rota protegida (GET /perfil) ---
app.get('/perfil', verifyToken, (req, res) => {
  // Apenas quem tiver um token válido chegará a este ponto
  // req.user contém as informações do payload do token
  return res.json({ message: `Bem-vindo, ${req.user.username}!`, usuario: req.user });
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Servidor rodando na porta ${PORT}`);
});