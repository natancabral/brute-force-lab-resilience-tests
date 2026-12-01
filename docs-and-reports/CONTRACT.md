# Contrato HTTP comum — java-api, golang-api, csharp-api, python-api & rust-api

As cinco APIs implementam exatamente este contrato, com o mesmo domínio, as mesmas regras de
segurança e os mesmos formatos de resposta, para permitir comparação direta:

| Projeto | Stack | Porta padrão |
|---|---|---|
| `java-api/` | Spring Boot 3 / Java 17 | **8881** |
| `golang-api/` | Go 1.26 / `net/http` | **8882** |
| `csharp-api/` | ASP.NET Core 8 / C# | **8883** |
| `python-api/` | FastAPI / Python | **8884** |
| `rust-api/` | axum 0.7 / Rust | **8885** |

Todas as portas são configuráveis via env var `PORT`; os valores acima são só o padrão de cada
projeto quando `PORT` não é definida.

## Domínio

### User (tabela `users`)
| campo | tipo | observação |
|---|---|---|
| id | TEXT (UUID) | PK |
| email | TEXT | único, case-insensitive |
| password_hash | TEXT | Argon2id |
| role | TEXT | `ADMIN` \| `USER` |
| failed_attempts | INTEGER | zera no login OK |
| locked_until | TEXT (ISO-8601, nullable) | lockout progressivo |
| created_at | TEXT (ISO-8601) | |

### Product (tabela `products`) — recurso CRUD
| campo | tipo | observação |
|---|---|---|
| id | TEXT (UUID) | PK |
| sku | TEXT | único |
| name | TEXT | 1..120 chars |
| description | TEXT | 0..2000 chars |
| price_cents | INTEGER | >= 0 |
| stock | INTEGER | >= 0 |
| active | INTEGER (bool) | |
| owner_id | TEXT (UUID) | FK users.id |
| created_at / updated_at | TEXT (ISO-8601) | |
| version | INTEGER | optimistic locking |

### RefreshToken (tabela `refresh_tokens`)
| id | user_id | token_hash (SHA-256) | family_id | expires_at | revoked_at | replaced_by |

### AuditEvent (tabela `audit_events`)
| id | type | actor | ip | details (JSON) | created_at |

## Endpoints

Prefixo: `/api/v1`. Content-Type: `application/json` (requisições e respostas);
erros em `application/problem+json` (RFC 7807): `{type, title, status, detail, instance}`.

| Método | Rota | Auth | Rate limit dedicado |
|---|---|---|---|
| GET  | `/health` | público | — |
| GET  | `/ready` | público | — |
| GET  | `/metrics` | loopback ou ADMIN | — |
| POST | `/api/v1/auth/register` | público | 3/min por IP |
| POST | `/api/v1/auth/login` | público | 5/min por IP+email **e** 20/min por IP, lockout progressivo |
| POST | `/api/v1/auth/refresh` | refresh token (cookie ou body) | 10/min por IP |
| POST | `/api/v1/auth/logout` | Bearer JWT | — |
| GET  | `/api/v1/products` | Bearer JWT | 100/min por usuário |
| GET  | `/api/v1/products/{id}` | Bearer JWT | 100/min por usuário |
| POST | `/api/v1/products` | Bearer JWT | 30/min por usuário |
| PUT  | `/api/v1/products/{id}` | Bearer JWT (owner ou ADMIN) | 30/min |
| PATCH| `/api/v1/products/{id}` | Bearer JWT (owner ou ADMIN) | 30/min |
| DELETE | `/api/v1/products/{id}` | Bearer JWT, role ADMIN | 30/min |

Paginação: `?page=0&size=20&q=termo`, `size` máx 100. Resposta de listagem:
`{items: [...], page, size, total}`.

### POST /auth/register
Body: `{email, password}`. 201 → `{id, email, role}`. 409 se email já existe,
com `detail` fixo `"registration could not be completed"` nas quatro APIs (nunca
"already in use"/"already registered") e o mesmo tempo de resposta (o hash da
senha é calculado também no caminho do 409).

Limitação aceita: o status 409 por si só ainda revela que o email existe.
Fechar isso exige responder 201/202 sempre e confirmar a conta por email, fluxo
que este contrato não tem. A mitigação é o rate limit de 3/min por IP no
registro e o lockout pesar sobre `(ip, email)`.

Política de senha (única para as quatro APIs): **12 a 128 caracteres**, sem
regras de composição (maiúscula/dígito/símbolo), seguindo o NIST SP 800-63B.
Violação → 400.

### POST /auth/login
Body: `{email, password}`. 200 → `{accessToken, refreshToken, expiresIn}`.
401 para credenciais inválidas **ou** usuário inexistente (mesma mensagem,
mesmo tempo de resposta — hash dummy quando usuário não existe).
423 (Locked) quando a conta está em lockout, com `Retry-After` em segundos.
429 quando o rate limit da rota é excedido, com `Retry-After`.

### POST /auth/refresh
Body: `{refreshToken}`. 200 → novo par `{accessToken, refreshToken, expiresIn}`
(rotação: o token antigo é revogado). 401 se expirado/revogado; reuso de um
token já rotacionado revoga toda a família (`TokenReuseDetected`) e retorna 401.

### POST /auth/logout
Header `Authorization: Bearer <accessToken>`. Coloca o `jti` do access token
numa denylist até sua expiração **e revoga todos os refresh tokens ativos do
usuário** (o access token não carrega a família do refresh, então "o refresh
associado" é implementado como todos os do usuário). Sem isso o refresh de 7
dias continuaria emitindo access tokens e o logout não encerraria a sessão. 204.

## JWT (access token)

- Algoritmo fixo: **EdDSA (Ed25519)**. Nunca aceitar `alg: none` ou troca de
  algoritmo (confusão HS/RS).
- Claims: `iss`, `aud`, `sub` (user id), `role`, `jti`, `iat`, `nbf`, `exp`
  (access = 10 min).
- Header `kid` identifica a chave ativa (permite rotação).
- Clock skew tolerado: 30s.

## Refresh token

- Valor opaco aleatório de 256 bits (base64url), nunca é um JWT.
- Armazenado apenas como hash SHA-256; o valor em claro só existe na resposta
  ao cliente.
- TTL: 7 dias. Rotação a cada uso (gera novo, revoga o antigo, mantém
  `family_id`). Reuso de token já revogado revoga toda a família.
- A rotação **reivindica** o token antigo com uma escrita condicional única
  (`UPDATE ... SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`) **antes**
  de emitir o novo par. Se nenhuma linha mudou, outra requisição já rotacionou:
  trata como reuso (revoga a família, `TokenReuseDetected`, 401). Assim duas
  chamadas simultâneas com o mesmo token nunca recebem dois pares válidos.
- O `role` do access token vem do banco a cada refresh. Uma mudança de papel
  vale no próximo refresh; o access já emitido segue com o papel antigo até
  expirar (10 min), janela aceita para manter o JWT sem estado.

## Anti força bruta / lockout

Contagem por `(email)` e por `(ip, email)`. 5 falhas → lock 15 min; cada ciclo
subsequente de falhas dobra o lockout até um teto (ex. 2h). Reset do contador
em login bem-sucedido. Emite evento `LoginFailed` / `AccountLocked`.

O contador `failed_attempts` é incrementado no banco numa escrita única
(`UPDATE users SET failed_attempts = failed_attempts + 1 ... RETURNING
failed_attempts`), nunca lido, somado em memória e gravado de volta: tentativas
paralelas não podem perder incrementos e ficar abaixo do limite. O lock grava só
`locked_until`.

O lockout não revoga sessões já abertas: se revogasse, qualquer um poderia
derrubar a sessão da vítima errando a senha dela cinco vezes.

## Rate limiting

Token bucket **contínuo** (capacidade = limite, recarga = limite/janela) por IP
(limite global) e por rota sensível (ver tabela acima), nas quatro APIs. Janela
fixa não é aceita: na virada da janela o limite inteiro cabe duas vezes seguidas.
Resposta 429 inclui `Retry-After`. Após N violações seguidas de um mesmo IP,
bloqueio temporário adicional (ex. 10 min) com evento `IpBanned`.

O login tem dois baldes: por IP+email (o do contrato) e por IP, este somando
todos os emails. Sem o segundo, um spray (uma tentativa por email) ganha um
balde novo a cada email e nunca é contido. A chave de email é normalizada
(trim + minúsculas).

Baldes e bans ficam em memória do processo (instância única). Um restart
zera a defesa por IP, enquanto o lockout de conta, que está no SQLite,
permanece. Para mais de uma instância, mover para um armazenamento
compartilhado (ex. Redis).

## Headers de segurança (todas as respostas)

`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'`,
`Referrer-Policy: no-referrer`, `Cache-Control: no-store` (em rotas de auth),
sem header `Server`/`X-Powered-By`.

## Hardening HTTP

Corpo máx 1 MB; timeouts de leitura de header/corpo e de escrita configurados
(mitiga slowloris); limite de conexões simultâneas com rejeição rápida (503)
quando excedido; CORS por allow-list configurável via env.

## Eventos (assíncronos, mesmo conjunto nos dois)

`UserRegistered`, `LoginSucceeded`, `LoginFailed`, `AccountLocked`,
`RateLimited`, `IpBanned`, `TokenReuseDetected`, `ProductCreated`,
`ProductUpdated`, `ProductDeleted`. Subscriber grava em `audit_events` e emite
log estruturado JSON; nunca bloqueia a requisição (fila com limite, descarta
com log se cheia).

## SQLite

Arquivo em `<projeto>/data/shop.db`, criado automaticamente no primeiro boot
(diretório criado se não existir). Pragmas: `journal_mode=WAL`,
`busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`. Chaves JWT
(Ed25519) geradas no primeiro boot em `<projeto>/data/keys/` (permissão 0600)
se não existirem.

## Variáveis de ambiente (mesmos nomes nos dois)

`PORT`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` (seed opcional do admin), `JWT_ISSUER`,
`JWT_AUDIENCE`, `ACCESS_TOKEN_TTL_MIN` (default 10), `REFRESH_TOKEN_TTL_DAYS`
(default 7), `RATE_LIMIT_LOGIN_PER_MIN` (default 5, por IP+email),
`RATE_LIMIT_LOGIN_IP_PER_MIN` (default 20, por IP), `RATE_LIMIT_GLOBAL_PER_SEC`,
`CORS_ALLOWED_ORIGINS`, `LOG_LEVEL`. golang-api e python-api aceitam também
`SWAGGER_ENABLED` (default `true`): a UI deles carrega o swagger-ui-dist do
jsDelivr com CSP relaxada naquela rota, então use `false` fora do
desenvolvimento.

## Verificação do contrato

`./start.sh --scenario contract` sobe as quatro APIs do zero e roda o mesmo
conjunto de asserções em todas: política de senha, 409 genérico, logout
revogando o refresh, rotação concorrente com um único vencedor, lockout sob
falhas paralelas e spray contido por IP. Qualquer FAIL faz o `restest` sair com
código 1. Uma implementação que se afaste deste documento falha ali, mesmo que
os testes da própria stack passem.
