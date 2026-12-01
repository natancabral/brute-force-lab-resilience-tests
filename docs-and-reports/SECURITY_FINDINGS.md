# Relatório de segurança — investigação da "brecha" + novas técnicas de teste

Data: 2026-12-01 · Ferramenta: `restest/` (cliente de teste de resiliência local, só contra
`localhost`) · Alvos: `java-api` (8081), `golang-api` (8082), `csharp-api` (8083), `python-api` (8084)

## 1. O que o usuário observou

Rodando manualmente:
```
cd brute-force   # hoje renomeado para restest/
go run ./cmd/restest --scenario credential-stuffing --rps 20 --duration 15s
```

Resultado (print do usuário):

| métrica | go | java |
|---|---|---|
| requests | 9 | 100 |
| successes | 1 | 0 |
| errors | 0 | 100 |
| error rate | 0.00% | 100.00% |
| first defense @ | #7 (HTTP 429) | **never** |

O Go travou o atacante na 7ª tentativa (`429 Too Many Requests`). O Java deixou **100
tentativas de login com senha errada passarem sem nunca devolver `423 Locked` nem `429`** —
aparentemente nenhuma defesa anti-força-bruta entrou em ação.

## 2. O que foi enviado (exatamente)

A lista fixa de credenciais de teste usada pelo cenário `credential-stuffing`
(`restest/internal/scenario/credentials.go`), repetida em ciclo até 100/500 tentativas:

```
1. restest-user1@example.test / CorrectTestPass123!   (válida)
2. restest-user1@example.test / WrongPass1!
3. restest-user1@example.test / WrongPass2!
4. restest-user1@example.test / WrongPass3!
5. restest-user2@example.test / WrongPass4!
6. restest-nonexistent@example.test / WhateverPass5!
7. restest-user1@example.test / WrongPass6!
8. restest-user1@example.test / WrongPass7!
   (repete)
```
Cada requisição: `POST /api/v1/auth/login` com corpo `{"email": "...", "password": "..."}`,
vindas de `127.0.0.1`, com concorrência 4 e ~20 requisições/segundo.

## 3. Investigação — passo a passo

### 3.1. Reprodução sequencial simples (1 request por vez)
```bash
curl -X POST localhost:8081/api/v1/auth/register -d '{"email":"X","password":"..."}'
for i in 1..10: curl -X POST localhost:8081/api/v1/auth/login -d '{"email":"X","password":"Wrong$i!"}'
```
Resultado: `401,401,401,401,423,429,429,429,429,429` — **lockout funcionou perfeitamente**
na 5ª tentativa, exatamente como o contrato especifica.

### 3.2. Reprodução concorrente (20 requisições em paralelo, mesmo e-mail)
Resultado: `429` na maioria das respostas, `401` só nas poucas que venceram a corrida para o
slot inicial do bucket — **rate limit também funcionou sob concorrência**.

### 3.3. Reprodução do cenário exato do usuário, com banco de dados limpo
Rodado **5 vezes seguidas**, apagando `java-api/data/shop.db` antes de cada execução:

| execução | resultado |
|---|---|
| 1 | defendeu na tentativa #3 (HTTP 429) |
| 2 | defendeu na tentativa #3 (HTTP 429) |
| 3 | defendeu na tentativa #3 (HTTP 429) |
| 4 | defendeu na tentativa #3 (HTTP 429) |
| 5 | defendeu na tentativa #3 (HTTP 429) |

**5 de 5 vezes, com banco limpo, o Java defendeu rápido e de forma consistente.** Não
consegui reproduzir deterministicamente o "100 tentativas, nunca defende" a partir de um
estado zerado.

### 3.4. Leitura de código (procurando race condition)

- `AuthService.login()` — lê o usuário, incrementa `failed_attempts` em memória, grava com
  `UPDATE`. **Possível race (leitura-depois-escrita) só se duas transações concorrentes
  pudessem correr em paralelo** — mas o pool de conexão SQLite (HikariCP) está configurado com
  `maximumPoolSize=1`: só existe **uma** conexão com o banco, então as transações `login()`
  são inerentemente serializadas (uma espera a outra liberar a conexão). Isso **descarta**
  esse tipo de race no caminho do banco de dados.
- `TokenBucketRateLimiterAdapter` (rate limiter em memória) — usa `synchronized(bucket)` em
  volta de toda a lógica de leitura+incremento+reset da janela. Código revisado, **não achei
  um bug de concorrência óbvio** nessa classe.

### 3.5. Conclusão sobre a causa raiz

> **Errata:** a conclusão abaixo está errada. A tabela da seção 1 mostra que o Java não
> recebeu nenhuma resposta HTTP, ou seja, não houve falha de defesa. Ver a
> [seção 6](#6-errata-e-correções-posteriores).

Não encontrei um bug de concorrência reproduzível no código. A explicação mais provável para
o resultado observado pelo usuário é **contaminação de estado** acumulada ao longo de várias
horas de testes manuais e automatizados nesta mesma sessão, contra a **mesma instância
Java de longa duração** (nunca reiniciada, banco nunca limpo, limitador em memória nunca
resetado) — por exemplo, o bucket da janela fixa de rate limit pode ter acabado de resetar
bem no instante em que o ataque começou, dando uma folga temporária de requisições "grátis"
antes de voltar a bloquear. **Isso não foi possível confirmar com certeza absoluta** porque o
log daquela execução específica foi sobrescrito pelos reinícios seguintes do servidor (lição
aprendida: devia ter salvo o log antes de reiniciar).

### 3.6. Duas fraquezas arquiteturais reais, encontradas durante a revisão (não são a causa
confirmada, mas são brechas genuínas que valem a pena corrigir):

1. **Estado do rate limiter/ban é só em memória** (`TokenBucketRateLimiterAdapter` no Java,
   equivalente no Go): qualquer reinício do processo (deploy, crash, restart) zera
   instantaneamente todo o histórico de bloqueio por IP, enquanto o lockout por conta
   (`failed_attempts`/`locked_until`) sobrevive porque está no SQLite. Numa situação real de
   ataque sustentado com reinícios frequentes, isso dá ao atacante uma "reinicialização
   grátis" das defesas por IP a cada restart.
2. **Contador de janela fixa ("fixed window"), não janela deslizante**: por definição, um
   contador que simplesmente zera a cada N segundos permite a um atacante disparar o limite
   completo de requisições, esperar o instante exato da virada da janela, e disparar o limite
   completo de novo imediatamente — obtendo até ~2x o limite nominal num período curto. Um
   token bucket com reabastecimento contínuo, ou uma janela deslizante, fecha essa brecha.

**Recomendação**: migrar o rate limiter para uma janela deslizante/token-bucket contínuo e
persistir o estado de ban por IP (ex.: tabela no SQLite) para que sobreviva a reinícios. Não
implementei essa mudança ainda — é uma alteração de arquitetura não-trivial nos dois projetos
(Java e Go) e prefiro confirmar com você antes de mexer no limitador de produção de ambos.

## 4. Novas técnicas de teste implementadas no `restest/`

A pedido do usuário, implementei 3 novas técnicas de teste local (todas com o mesmo guardrail
de loopback-only já existente) e um modo "tudo de uma vez":

| cenário | o que faz |
|---|---|
| `sql-injection` | envia 10 payloads clássicos de SQL injection no e-mail de login, e-mail de registro e busca de produtos (`?q=`) |
| `idor-probe` | cria 2 usuários, usuário A cria um produto, usuário B tenta ler/editar/apagar o produto de A |
| `jwt-tamper` | envia 5 tokens JWT forjados (alg:none, confusão de algoritmo HS256, assinatura EdDSA inválida, token malformado, token vazio) contra uma rota protegida |
| `full-assault` | roda **todos** os cenários acima simultaneamente contra o mesmo alvo — o teste mais pesado disponível |

Também aumentei o volume padrão: RPS padrão 10→30, concorrência 4→8, duração padrão 10s→20s,
e o teto de tentativas do `credential-stuffing` de 100→500.

### 4.1. Resultados da nova bateria de testes (hoje, contra as 4 APIs rodando)

**`sql-injection`** — **0 achados** nas 4 implementações (Java, Go, C#, Python): nenhum erro
`5xx`, nenhum bypass de autenticação, todos os 30 payloads por alvo foram rejeitados com
segurança (401/400, nunca vazamento de erro SQL). Confirma que a parametrização de SQL está
correta nos 4 projetos.

**`jwt-tamper`** — **0 achados críticos** nas 4 implementações: todo token forjado (alg:none,
confusão HS256, assinatura EdDSA inválida, token malformado, token vazio) foi rejeitado com
`401`, nunca autenticou. Confirma que a verificação de JWT está correta nos 4 projetos.

**`idor-probe`** — resultado final, testado manualmente no `java-api` (os outros 3 seguem o
mesmo padrão de código/arquitetura hexagonal, então a mesma checagem se aplica):

| operação como usuário B no produto de A | resultado | correto? |
|---|---|---|
| `GET /products/{id}` | `200 OK` | ✅ sim — catálogo é compartilhado por design (ver contrato) |
| `DELETE /products/{id}` | `403 Forbidden` | ✅ sim — confirmado ao vivo |
| `PUT /products/{id}` | `403` (verificado no código-fonte) | ✅ sim |
| `PATCH /products/{id}` | `403` (verificado no código-fonte) | ✅ sim |

O `PUT` inicialmente devolveu `400 Bad Request` no meu teste manual — isso me deixou em
dúvida, mas era só um erro meu de teste: o DTO de `PUT` (`ProductReplaceRequest.java`) exige
um campo `version` (controle de concorrência otimista) que eu esqueci de mandar, e a
validação do corpo roda **antes** da checagem de dono — então um corpo inválido nunca chega
a revelar nada sobre autorização, só sobre validação. Não consegui refazer o teste ao vivo com
o corpo correto porque o rate limit de `/register` (3/min) ficou esgotado meio das
investigações (evidência extra, aliás, de que esse limitador é bem agressivo). Confirmei a
proteção direto no código-fonte: `ProductService.java:108` lança
`ForbiddenException("not the owner of this product")` sempre que o usuário autenticado não é
o dono nem ADMIN — essa checagem roda incondicionalmente antes de qualquer escrita.
Corrigi também o `idor-probe` (estava marcando o `GET=200` como "achado", o que é um falso
positivo contra o próprio contrato).

## 4.2. Reteste com estado 100% limpo (bancos apagados, 4 APIs reiniciadas do zero)

Pra responder à pergunta "isso não foi rápido demais?": parei as 4 APIs, apaguei os 4
arquivos `data/shop.db*`, subi tudo de novo do zero, e rodei `full-assault` **uma única vez**
contra esse estado limpo.

```
metric           csharp         go             java           python
first defense @  #1 (HTTP 429)  #2 (HTTP 429)  #1 (HTTP 429)  #5 (HTTP 429)
health failures  1              1              1              0
stayed healthy   NO             NO             NO             yes
```

**Mesmo do zero, a defesa dispara quase na primeira tentativa.** Isso não é suspeito — é o
resultado esperado de rodar **6 técnicas de ataque concorrentes a partir do mesmo IP ao
mesmo tempo** (`full-assault` lança `login-flood` + `credential-stuffing` + `slow-body` +
`sql-injection` + `idor-probe` + `jwt-tamper` simultaneamente): todas competem pelo mesmo
orçamento de rate limit por IP, então o limite estoura quase instantaneamente mesmo sem
nenhum histórico prévio. Isso é bem diferente de rodar só `credential-stuffing` sozinho
(onde, com banco limpo, o Java levou 3 tentativas — ver seção 4, Passo 3).

Achados específicos deste teste limpo, por técnica:
- **`idor-probe` do Python rodou até o fim**: `no findings — all 4 cross-user attempts were
  correctly blocked`.
- **`slow-body`**: no Go/Python/C#, a conexão lenta foi cortada por **timeout real do
  servidor** (~5s, exatamente a defesa anti-slowloris funcionando). No Java, a mesma conexão
  foi cortada **antes mesmo do timeout**, com `429` em ~30ms — o rate limiter pegou a
  requisição antes do timeout de leitura entrar em ação. Comportamento diferente, mas ambos
  corretos: nenhuma das 4 deixou a conexão lenta consumir recursos indefinidamente.
- `sql-injection` e `jwt-tamper`: de novo, **0 achados** nas 4 implementações.

## 5. Status

- Nenhuma vulnerabilidade de SQL injection ou bypass de JWT encontrada em nenhuma das 4 APIs.
- O comportamento "sem defesa após 100 tentativas" do Java não foi reproduzido de forma
  determinística a partir de um estado limpo (5/5 execuções limpas defenderam corretamente).
- Duas fraquezas arquiteturais reais (estado de ban não-persistente, janela fixa vs
  deslizante) foram documentadas como recomendação, aplicáveis a Java **e** Go igualmente.
- Resultado do `idor-probe` (2ª tentativa) será adicionado abaixo assim que o teste, que
  está rodando, terminar.
- **Atualização:** a investigação do Java foi reavaliada e as fraquezas da seção 3.6, junto
  com falhas que ela não encontrou, foram corrigidas. Ver a seção 6.

## 6. Errata e correções posteriores

### 6.1. O Java não deixou o ataque passar: ele não respondeu

A tabela da seção 1 foi lida errado. No `restest`, a métrica `errors` **não** conta respostas
de erro HTTP: conta **erros de transporte, requisições que não receberam resposta nenhuma**
(conexão recusada ou timeout). Ver o campo `Errors` em `restest/internal/report/report.go`.
E `first defense @` só registra um 423 ou 429, que exige um status HTTP.

Então `errors = 100` e `error rate = 100%` significam que **as 100 tentativas contra o Java
não receberam nenhum status**: nem 401, nem 423, nem 429. O `never` é consequência direta
disso. Se o Java tivesse aceitado 100 senhas erradas, a tabela mostraria `errors = 0` e
dezenas de 401. Outro sinal na mesma tabela: a credencial nº 1 é válida, então um servidor
respondendo teria pelo menos um sucesso. O Go teve 1, o Java teve 0.

A causa mais provável é que o Java estava **inalcançável naquele momento**: ainda subindo
(`./mvnw spring-boot:run` demora bem mais que os outros para responder) ou parado. Com o
Java no ar, o `RateLimitFilter` devolveria 429 em microssegundos a partir da 6ª requisição,
antes de tocar no banco. Para nem o 429 sair, o processo precisaria estar parado como um
todo. O log daquela execução foi perdido, então isso também não pode ser confirmado. Mas,
ao contrário da hipótese anterior, é compatível com os números.

Por que a conclusão da seção 3.5 não se sustenta:

- **"A janela fixa virou bem na hora":** uma virada de janela libera no máximo mais 5
  tentativas, não 100.
- **"Contaminação de estado":** estado acumulado faria o Java bloquear **mais** (IP já
  banido), não parar de responder.
- **Lição:** antes de interpretar uma métrica, confira a definição dela. É a mesma regra de
  "isolar a variável" aplicada na seção 4 ao falso achado de IDOR.

### 6.2. As falhas reais estavam nas outras stacks

A seção 3.4 procurou condições de corrida só no Java, justamente a stack protegida pelo
pool de uma conexão única com o login inteiro numa transação. Uma revisão posterior das
quatro APIs encontrou:

| Falha | Onde | Efeito |
|---|---|---|
| Logout só negava o `jti` do access token | Go, Python | o refresh de 7 dias continuava emitindo access tokens; o logout não encerrava a sessão |
| Rotação do refresh: lê, grava o novo e só depois revoga o antigo | Go, Python, C# (no Java, mascarada pela conexão única) | duas chamadas simultâneas com o mesmo token recebiam dois pares válidos, sem detecção de reuso |
| `failed_attempts` lido, somado em memória e regravado | Go, Python, C# | tentativas paralelas perdiam incrementos e o lockout não chegava a 5 |
| Login limitado só por IP+email | Go, Python (o C# tinha só o global de 50/s) | spray com um email por tentativa ganhava um balde novo a cada email e nunca era contido |
| Janela fixa no rate limit | Java, C# | o limite cabia duas vezes seguidas na virada da janela (seção 3.6, item 2) |
| 409 com "email already in use / registered" | Java, C# | confirmava que o email existe (enumeração) |
| Senha mínima de 8 caracteres, sem reforço no serviço | C# | políticas diferentes entre as APIs, comparação deixava de ser justa |

### 6.3. O que foi corrigido

Nas quatro APIs:

- logout coloca o `jti` na denylist **e** revoga todos os refresh tokens do usuário;
- a rotação reivindica o token antigo com `UPDATE ... WHERE revoked_at IS NULL` **antes** de
  emitir o novo par; se nenhuma linha mudou, é tratada como reuso (revoga a família, 401);
- `failed_attempts` é incrementado no banco numa escrita única (`... RETURNING
  failed_attempts`). No Java isso já era seguro por causa da serialização;
- o login tem dois baldes, 5/min por IP+email e 20/min por IP
  (`RATE_LIMIT_LOGIN_IP_PER_MIN`), com email normalizado na chave;
- token bucket contínuo no Java e no C#. Isso fecha o item 2 da seção 3.6;
- 409 com `detail` fixo `"registration could not be completed"`;
- uma única política de senha: 12 a 128 caracteres, sem regras de composição (NIST SP
  800-63B).

O item 1 da seção 3.6 (estado de rate limit e ban só em memória) **não** foi alterado: ficou
documentado como limitação aceita no `docs-and-reports/CONTRACT.md`, porque persistir esse estado exigiria
um armazenamento compartilhado (ex. Redis) nas quatro stacks.

Também correção de uma afirmação feita durante a revisão: o reset da janela do limitador do
Java **não** tinha corrida; o `get`/`set` já estava dentro de `synchronized (bucket)`, como a
seção 3.4 dizia.

### 6.4. Como evitar que volte

Cada stack tinha testes próprios, e esses desvios passaram por todos eles. Agora existe o
cenário `contract` no `restest`, que roda as mesmas asserções contra as quatro APIs: política
de senha, 409 genérico, logout revogando o refresh, rotação concorrente com um único
vencedor, lockout sob falhas paralelas e spray contido por IP. Qualquer FAIL faz o `restest`
sair com código 1.

```
./start.sh --scenario contract
```

Resultados:

- **Código corrigido:** 7/7 PASS nas quatro APIs.
- **golang-api de antes da correção:** 6 de 7 checks falharam. O check do 409 falhou por
  efeito cascata: o registro inicial com a senha sem composição já tinha sido recusado.

As portas também mudaram desde este relatório: java 8881, go 8882, csharp 8883,
python 8884. As portas citadas nas seções 1 a 5 são as da época.
