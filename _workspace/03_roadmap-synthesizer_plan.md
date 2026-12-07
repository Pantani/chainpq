# chainpq — Plano de Próximos Passos (refresh pós-expansão de adapters)

_Sintetizado em 2026-12-06 pela harness de next-steps (spec-tracker + code-auditor
→ roadmap-synthesizer). Branch `Pantani/next-steps-63e41e`, HEAD `7cd448d`
(#18 "repair adapter lists mangled by union merges"). O plano anterior
(`_workspace_prev/03_roadmap-synthesizer_plan.md`) foi feito em HEAD `4f7a4ba`, **antes**
da onda de adapters #13–#18 — portanto este é um refresh com forte drift, não um
diff cosmético._

Fontes: `_workspace/01_code-auditor_findings.md` (interno — todos os 10 módulos Go,
cada verificação executada e citada), `_workspace/02_spec-tracker_candidates.md`
(externo — cada afirmação ligada a uma fonte primária), reconciliado com
`docs/ROADMAP.md`.

---

## Sumário executivo

**O estado é excelente e o ciclo é leve — honestamente.** O code-auditor executou o
gate completo nos **10 módulos** (`.`, `adapters/{cosmos, cosmos-next, ethereum,
bitcoin, near, aptos, sui, substrate, solana}`): todos compilam, passam `vet`,
`golangci-lint` 0 issues, `gocyclo ≤6`/`gocognit ≤8`, testes race-clean, ≥90% de
cobertura por pacote e `govulncheck` com **0 vulnerabilidades chamadas** em toda
parte. Nenhum caminho de vazamento de segredo nos sete adapters novos. O ciclo
anterior (pins 200/202, `xiLen`, varredura multi-scheme de godoc) está todo
resolvido.

**O movimento mais importante deste ciclo foi o NOW-1: o guard de scheme ausente
no adapter Substrate (CODE-1), ✅ já corrigido neste PR (#19).** Era a única lacuna
real de correção/consistência do código — `substrate.SignOperation` era o único dos
sete adapters Go-only que não rejeitava ML-DSA-44/87, deixando uma armadilha
fail-closed tardia e sem teste de rejeição cross-scheme; agora rejeita, com teste
table-driven. Tudo o mais é drift de documentação
(interna e de `COMPATIBILITY.md` contra a realidade upstream) e dívida de
copy-paste.

Os dois sinais externos **novos e materiais**: **Sui** agora tem ML-DSA-65 **nativo**
em devnet (SPEC-15) e **NEAR** teria lançado assinatura ML-DSA nativa em protocolo
(SPEC-16, nível não confirmado). Ambos tornam os caveats de `docs/COMPATIBILITY.md`
("nenhuma verificação ML-DSA nativa existe") **factualmente em drift** — vira um fix
de doc agora e abre candidatos de adapter real no futuro. Nada disso implica prontidão
para fundos reais.

**O gate duro continua imóvel e acima de tudo.**

---

## O gate duro (imóvel — reafirmado)

chainpq **não** pode proteger fundos reais, chaves de produção ou qualquer coisa de
valor até que **os três** se cumpram:

1. a derivação PQHD que ele mira atinja um release **estável (v1.0, não-draft)**,
2. a implementação passe por uma **auditoria de segurança independente de terceiros**, e
3. as release notes **removam o marcador EXPERIMENTAL**.

**O que hoje bloqueia o gate (re-verificado 2026-12-06):**
- **(1) PQHD ainda é draft, sem release.** O HEAD de `github.com/pqdh/pqhd` continua
  exatamente o commit pinado `c98c938…`, **sem tags/releases** (SPEC-1). A derivação
  deve mudar antes da v1.0; as chaves não são estáveis entre revisões do draft.
- **(2) Nenhuma auditoria independente ocorreu.** A cola de CKD in-house
  (`bip32.go`) tem doc de revisão + fuzzers dedicados, mas continua sendo cripto-cola
  caseira e parte da superfície eventual de auditoria.
- **(3) O marcador EXPERIMENTAL permanece** até (1) e (2) se cumprirem.

Nada nos tiers abaixo implica prontidão. Usar uma primitiva de stdlib
(`crypto/mldsa`) **não** torna o sistema ao redor validado ou auditado.

---

## Convergência de scheme — o enquadramento que atravessa tudo (SPEC-17)

Todos os adapters emitem **ML-DSA-65**. Mas as cadeias se dividem por *qual* scheme PQ
adotam, e só duas convergem com chainpq:

| Scheme upstream | Cadeias | Situação para chainpq |
|---|---|---|
| **ML-DSA-65** (o de chainpq) | **Cosmos** (#26872, SPEC-2) · **Sui** (nativo em devnet, SPEC-15) | únicos alvos convergentes |
| **ML-DSA-44** | Ethereum (EIP-8051/8164, SPEC-7/8) · Solana recovery keys (SPEC-13) | adapter emite 65, não 44 |
| **Hash-based / SLH-DSA / Falcon (FN-DSA)** | Aptos (AIP-137) · Polkadot (SPEC-14) · trilha de vault do Sui · candidatos do Bitcoin (SPEC-12) · Falcon "em consideração" no NEAR | chainpq não implementa (bloqueado em stdlib) |

Consequência honesta: a maioria dos adapters permanece **ilustrativa** mesmo com
trabalho PQ real chegando upstream, porque o upstream mira outro scheme. Só
Cosmos e Sui são apostas de convergência. Isso deve entrar no `ROADMAP.md` (NEXT-3)
para que os protótipos não sejam confundidos com convergência.

---

## NOW — pequeno, verificado, desbloqueado

### [NOW-1] Corrigir o guard de scheme ausente no adapter Substrate + teste de rejeição cross-scheme ⭐
- **Status:** ✅ RESOLVIDO neste PR (#19, `fb688ce`) — guard `derivation.MLDSA65` (com `chainpq.ErrUnsupportedScheme`) + `TestSignOperationWrongScheme` adicionados; 7/7 adapters Go rejeitam agora o scheme errado. A descrição abaixo reflete o baseline `7cd448d`.
- **Tipo:** fix (correção/consistência + lacuna de teste) · **Impacto:** alto (única
  lacuna real de correção no código; contrato inconsistente com os 6 irmãos) ·
  **Esforço:** S · **Depende-de:** nada · **Confiança:** verificado (localização
  conferida no disco pelo auditor)
- **De:** CODE-1. `adapters/substrate/substrate.go:183-193` — `SignOperation` só faz o
  check `key == nil`; o pacote importa apenas `.../signature`, não `chainpq`/`derivation`.
  Como `signature.MLDSA65Key` é um alias de tipo para `signature.Key` (com tag de
  scheme), uma chave feita com `signature.NewFromSeed(derivation.MLDSA44/87, xi)` é
  atribuível a `substrate.SignOperation`. Os outros seis adapters a rejeitam com
  `chainpq.ErrUnsupportedScheme`; o Substrate não — ele assinaria com ML-DSA-44/87,
  devolveria assinatura de 2420/4627 bytes anunciando `SignatureSize = 3309`, e seu
  próprio `VerifyOperation` a rejeitaria por tamanho (`substrate.go:204`). Armadilha
  fail-closed tardia, não furo de segurança. O Substrate (#11) é anterior ao guard
  (#12) e não foi varrido; é também o único adapter **sem** teste de rejeição
  cross-scheme (6/7 têm).
- **Primeiro passo:** após o nil-check, adicionar
  `if key.Scheme() != derivation.MLDSA65 { return nil, nil, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme()) }`;
  acrescentar os imports `chainpq` + `derivation`; adicionar teste table-driven de
  rejeição ML-DSA-44/87 espelhando os irmãos; atualizar o doc-comment de
  `SignOperation` e o bloco "Fixed" do `CHANGELOG.md`.
- **Done-when:** o guard existe, o teste de rejeição cross-scheme passa, e `grep` sobre
  `adapters/*/*_test.go` mostra 7/7 adapters com teste de rejeição. Todos os gates
  verdes.
- **Fontes:** `adapters/substrate/substrate.go:183-193`, irmãos em
  `adapters/{ethereum:150,solana:169,near:204,aptos:179,sui:186,bitcoin:214}.go`,
  `CHANGELOG.md:11-19`.

### [NOW-2] Reescrever `docs/DEPENDENCIES.md` para os 10 módulos (dobra o CODE-3)
- **Tipo:** fix (drift / supply-chain) · **Impacto:** médio (superfície de dependência/
  licença é claim de destaque de chainpq; doc dá quadro incompleto e enganoso) ·
  **Esforço:** M · **Depende-de:** nada · **Confiança:** verificado
- **De:** CODE-2 + CODE-3. `docs/DEPENDENCIES.md:8-16` ainda descreve um repo de
  "três módulos" (root, Cosmos, Ethereum); as tabelas por-módulo (`:41-59`) e a tabela
  `govulncheck` (`:66-70`, 3 linhas) omitem `cosmos-next`, `bitcoin`, `near`, `aptos`,
  `sui`, `substrate`, `solana`. Não documentado concretamente: `golang.org/x/crypto`
  (BLAKE2b) é dep direta nova de **sui** e **substrate** (+ `golang.org/x/sys`
  indireta); `cosmos-sdk v0.55.1` é superfície nova em **cosmos-next**;
  bitcoin/near/aptos/solana não adicionam dependência de terceiros — requerem só o
  módulo core `github.com/Pantani/chainpq` (via `replace => ../..`), que o doc não afirma.
  CODE-3 é o claim stale paralelo em `docs/ROADMAP.md:46` ("govulncheck across all
  three modules") e `docs/DEPENDENCIES.md:64` ("all three modules have 0").
- **Primeiro passo:** reescrever a enumeração para os 10 módulos; adicionar linhas
  de dependência/licença (x/crypto BSD-3-Clause para sui+substrate; cosmos-sdk
  Apache-2.0 para cosmos-next; "só o módulo core `github.com/Pantani/chainpq`, sem
  dependência de terceiros" para bitcoin/near/aptos/solana); estender a tabela
  `govulncheck` para 10 linhas (todas
  **0 chamadas**; cosmos e cosmos-next com **3 não-chamadas** cada); trocar "three
  modules" por "all 10 modules" em `ROADMAP.md:46`. _Nota: `CHANGELOG.md:303,320` usa
  a mesma frase dentro de blocos de release datados — Keep-a-Changelog é append-only;
  **não** tocar._
- **Done-when:** DEPENDENCIES.md enumera 10 módulos com linhas de dep/licença e 10
  linhas de govulncheck; nenhum claim current-state de "three modules" sobrevive fora
  dos blocos históricos do CHANGELOG.

### [NOW-3] Varredura consolidada de drift em `COMPATIBILITY.md`/`ROADMAP.md` (SPEC-12/15/16/17) + typo CODE-5
- **Tipo:** fix (doc-drift) · **Impacto:** médio (os caveats de cadeia estão virando
  factualmente falsos conforme o PQ real chega upstream) · **Esforço:** S–M ·
  **Depende-de:** nada para o fix de doc · **Confiança:** ver por item abaixo
- **De:** SPEC-12 + SPEC-15 + SPEC-16 + SPEC-17 + CODE-5 — mesma raiz: a onda de
  adapters correu mais rápido que os docs de compatibilidade. Itens, **cada um com sua
  confiança**:
  - **Sui (SPEC-15) — _verificado_ (nativo em devnet) / _provável_ (datas).** A seção
    Sui de `docs/COMPATIBILITY.md` afirma "ML-DSA is **not** a native key type … no
    native on-chain ML-DSA verification exists". Falso desde o devnet protocol 139
    (devnet-v1.82.0, 12-out-2026): Sui adotou **ML-DSA-65 nativo** — exatamente o
    scheme que chainpq emite — com testnet **já disponível** (atualização do blog da
    Sui de 3-dez-2026; a FAQ ainda diz "progressing toward Testnet") e mainnet mirado
    Q1-2027. → suavizar para "sem ML-DSA-65 nativo em **mainnet** ainda (devnet protocol
    139 / testnet já têm; mainnet mirado Q1-2027)", mantendo que o payload do adapter ainda é protótipo,
    não o `TransactionData` BCS real.
  - **NEAR (SPEC-16) — _verificado_ (assinatura nativa ML-DSA existe) / _nível não
    confirmado_.** O blog da NEAR diz que a assinatura ML-DSA nativa entrou em protocolo
    no Q2-2026; o caveat NEAR em `COMPATIBILITY.md` ainda diz "ML-DSA is not a native
    key type … possible only inside a WASM contract". → suavizar para reconhecer
    access-keys ML-DSA nativas, **mas** sem afirmar paridade: o blog **não diz o nível**
    (44/65/87) — ver Questão Aberta #2. Manter o escopo honesto (o digest do adapter
    não é o hash Borsh real).
  - **Bitcoin (SPEC-12) — _verificado_.** Citar **BIP-360** (P2MR) nominalmente na seção
    Bitcoin como o veículo real de soft-fork que o adapter alude, substituindo o
    enquadramento hipotético de `OP_CHECKMLDSA` por "um futuro scheme BIP em camada
    sobre o P2MR do BIP-360", mantendo "cannot be spent on any network today". BIP-360
    **explicitamente não** adiciona verificação de assinatura PQ.
  - **Enquadramento de scheme-split (SPEC-17) — _verificado_.** Adicionar ao
    `docs/ROADMAP.md` a nota curta de "alinhamento de scheme PQ por cadeia" (a tabela
    acima), para os protótipos não serem lidos como apostas de convergência.
  - **Typo (CODE-5) — _nit_.** `adapters/aptos/aptos.go:254`: "Keccac-256" → "Keccak-256"
    (godoc exportado, chega ao `go doc`/pkg.go.dev).
- **Primeiro passo:** editar as seções Sui, NEAR e Bitcoin de `docs/COMPATIBILITY.md`,
  a nota de scheme-split no `ROADMAP.md`, e o typo em `aptos.go`, num único commit de
  docs (o typo pode ir junto por ser de uma linha).
- **Done-when:** as seções Sui/NEAR/Bitcoin refletem a realidade upstream re-verificada
  sem afirmar paridade não comprovada; `ROADMAP.md` tem a nota de scheme-split; `grep`
  por "Keccac" não retorna nada.

---

## NEXT — uma decisão cada (sequenciado após o NOW)

### [NEXT-1] Eliminar a dívida de copy-paste dos sete adapters Go-only — helper compartilhado _ou_ gate de consistência (CODE-4)
- **Tipo:** tech-debt (prevenção) · **Impacto:** alto a prazo (é a **causa-raiz** do
  CODE-1; sem gate, o próximo adapter repete o drift) · **Esforço:** M (teste de
  consistência) / L (pacote compartilhado + re-apontar adapters) · **Depende-de:**
  decisão arquitetural (abaixo) · **Confiança:** verificado
- **De:** CODE-4. Cada adapter re-declara, byte-a-byte ou quase: `PubKeySize = 1952` /
  `SignatureSize = 3309`; o trio `ErrNilKey`/`ErrInvalidPubKey`/`ErrInvalidSignature`;
  `clampNonNegative`; um helper `sha256sum`/`sha3sum`/`blake2256`;
  `leUint64`/`appendLEUint64`/`appendLEUint32`; o guard nil+scheme; e o preâmbulo de
  length-check de `VerifyOperation`. A duplicação já produziu divergência real:
  (a) CODE-1 (Substrate perdeu o guard); (b) drift de assinatura de API —
  `substrate.EstimateExtrinsicBytes` e seu `clampNonNegative` retornam `uint64`
  enquanto os estimadores estruturalmente idênticos de aptos/bitcoin/near/solana/sui
  retornam `int` (o `uint64` do ethereum é defensável — é gas, não bytes). Não há teste
  nem lint que fixe consistência cross-adapter. Obstáculo estrutural: cada adapter é seu
  próprio módulo com `replace … => ../..`, então um helper compartilhado precisa viver
  no módulo core importável, não num adapter irmão.
- **Decisão (ver Questão Aberta #1):** (i) extrair constantes/erros/encoders/guards para
  um pacote do módulo core que os adapters importam — colapsa ~7× a duplicação e torna
  o guard impossível de esquecer (durável, L); ou (ii) manter os adapters isolados e
  adicionar um teste de consistência cross-adapter (tamanhos iguais, guard presente,
  e a assinatura de cada estimador conforme a esperada **por adapter** — não uniforme:
  `substrate.EstimateExtrinsicBytes` e o gas-estimator do `ethereum` retornam `uint64`,
  os cinco demais retornam `int`) — guardrail barato (M).
- **Primeiro passo:** o mantenedor escolhe (i) ou (ii); se (ii), escrever o teste
  primeiro (fecharia o CODE-1 como efeito colateral regressivo).
- **Done-when:** ou um pacote core compartilhado existe e todos os adapters o importam,
  ou um teste de consistência cross-adapter falha quando um adapter diverge em
  tamanho/guard/assinatura de estimador.

### [NEXT-2] Decidir se o adapter Ethereum vai para ML-DSA-44 (scheme 200) contra o EIP-8051 — _DECISÃO (carregado), bloqueado em draft_
- **Tipo:** feature (ou tracking) · **Impacto:** médio (único adapter cujo spec-alvo é
  ML-DSA-44) · **Esforço:** M · **Depende-de:** EIP-8051 chegar a Review/Last Call com
  encoding de chave estável · **Confiança:** provável (gated em draft)
- **De:** SPEC-7 + SPEC-8. O adapter Ethereum segue hardwired em ML-DSA-65
  (`adapters/ethereum/ethereum.go`). As duas propostas PQ vivas do Ethereum miram
  **ML-DSA-44**: EIP-8051 (precompile de verificação, **Draft**, ML-DSA-44-only, aceita
  chave **expandida** de 20.512 bytes — não a chave FIPS 204 de 1312 B de chainpq — e
  verifica mensagem fixa de 32 B sem framing FIPS 204) e EIP-8164 (delegação de chave
  nativa ML-DSA-44 via EIP-7702, `0xef0101`, **Draft**). A memória NEXT-1 do mantenedor
  já registra: não re-apontar o adapter até um EIP chegar a Review/Last Call.
- **Primeiro passo (antes de qualquer build):** confirmar se o encoding de chave
  expandida do EIP-8051 está estável o bastante para mirar, e escopar a conversão
  FIPS-204-encoded → expanded-key.
- **Done-when:** ou (a) decisão registrada de deferir para track-only até EIP-8051
  Review/Last Call, ou (b) um spike de adapter com a conversão, round-trip-testado
  contra vetores do EIP-8051, sob o marcador EXPERIMENTAL. **Chamada de julgamento do
  mantenedor, não um ganho grátis.**

### [NEXT-3] (já absorvido no NOW-3) nota de scheme-split no ROADMAP
_A nota de enquadramento SPEC-17 está no NOW-3 porque é edição de doc pura; listada aqui
só para rastreabilidade do SPEC-17._

---

## LATER — bloqueado upstream ou fora de escopo (rastrear, não construir)

| Item | De | Por que later / confiança |
|------|----|---------------------------|
| **[L-1] Teste de paridade de derivação mnemonic-level contra o cosmos-sdk (default PQHD)** | SPEC-2 | A única feature-candidata real, e **bloqueada**. cosmos-sdk **PR #26872** ("derive ML-DSA-65 account keys with PQHD (BIP85) by default") **ainda aberto e bloqueado** (re-verificado 2026-12-06): change-requests de dianab-cl (13-nov) e aljo242 (17-nov) ainda bloqueiam, apesar do pedido de re-review em 3-dez no head `7ba669f103`; sem milestone/release-alvo. Adota o path **byte-idêntico** + scheme index 201 como **default** do SDK. **Quando mergear + sair num release taggeado**, adicionar teste "mesmo mnemonic → mesmo `xi`/pubkey" contra o SDK default-PQHD e promover o claim "derivation parity = NO". Até lá, manter o caveat de v0.55.x inalterado. _Verificado: path/default/estado-bloqueado; provável: forma final da API e release-alvo._ |
| **[L-2] Adapter Sui real (sobre ML-DSA-65 nativo)** | SPEC-15 | Convergência genuína (2ª cadeia, com Cosmos, onde as chaves ML-DSA-65 de chainpq podem ser nativamente verificáveis). Bloqueado até o formato de assinatura `TransactionData` BCS + flag-byte ML-DSA-65 estabilizar em mainnet (idealmente um SIP publicado). _Verificado (devnet + testnet nativos, blog de 3-dez-2026); provável (mainnet Q1-2027 é alvo de projeto)._ |
| **[L-3] Adapter NEAR real** | SPEC-16 | Bloqueado em confirmar o **nível** ML-DSA da NEAR e o formato de payload de assinatura (hash Borsh `Transaction`). O doc-fix vai agora (NOW-3); o adapter real espera. _Verificado (assinatura nativa existe); open question (nível)._ |
| **[L-4] Re-pin PQHD para v1.0** | SPEC-1 | HEAD upstream ainda é o commit pinado `c98c938…`, sem tags. Monitoramento puro; re-pin é movimento coordenado (código + vetores + `PROVENANCE.json` + CHANGELOG), nunca bump isolado. Opcional: nota datada "pin re-verified 2026-12-06". _Verificado._ |
| **[L-5] SLH-DSA (FIPS 205, schemes 300–311)** | SPEC-5 | Registry marca 300–311 active, mas a stdlib Go ainda **não tem `crypto/slhdsa`** nem proposta aceita. Viola a regra stdlib-only / no-hand-rolled-crypto. Rastrear a proposta stdlib. **Desbloquearia Aptos (AIP-137) e a trilha de vault do Sui.** _Verificado._ |
| **[L-6] ML-KEM (FIPS 203)** | SPEC-6 | Fora de escopo por design — chainpq é lib de *assinatura*. Bloqueador de viabilidade sumiu (`crypto/mlkem` é stdlib), mas se necessário seria capacidade *separada*, nunca no caminho de assinatura. _Verificado._ |
| **[L-7] FN-DSA / Falcon (FIPS 206, 400/401)** | SPEC-10 | Genuinamente *reserved* (params indefinidos) pendente FIPS 206, ainda draft (sem data IPD confirmada por página NIST primária). É o scheme que Polkadot (SPEC-14) e NEAR (Falcon "em consideração") nomeiam. Revisitar após finalização + params no registry + primitiva Go. _Verificado (reserved); data de publicação não confirmada._ |
| **[L-8] Multisig / agregação** | ROADMAP | Sem sinal novo; candidato quando a derivação single-key + o conjunto de schemes estabilizarem. |
| **[L-9] EIP-8164 / account abstraction (ML-DSA-44)** | SPEC-8 | Draft; reforça a direção do NEXT-2. Manter o enquadramento "prototype, not a ratified ERC". _Provável (status Draft carregado do pass anterior, não re-fetchado)._ |
| **[L-10] ERC-8499 / ERC-8517 tracking** | SPEC-9 | PQHD ≠ ERC-8499 (SLH-DSA / HKDF-SHA512, sem BIP-32) está correto; ponteiro ERC-8517 já presente nos docs. Tracking puro. _Provável (lifecycle não exposto na página)._ |
| **[L-11] Aptos / adapter não-ilustrativo** | SPEC-17 | AIP-137 = **SLH-DSA**, não ML-DSA; um path Aptos real precisa de SLH-DSA (bloqueado em L-5). O adapter ML-DSA-65 atual não alinha com a direção PQ da Aptos. _Verificado (AIP-137=SLH-DSA); provável (status Accepted vs proposed disputado)._ |

---

## Reconciliação vs `docs/ROADMAP.md`

| Item do ROADMAP | Status | Item do plano |
|-----------------|--------|---------------|
| Alpha scope: adapters isolados — Cosmos real + ETH/Solana/Substrate/NEAR/Aptos/Sui/Bitcoin protótipos (L32-44) | **done / listado** — os 10 módulos existem e são gated no CI | contexto do ciclo |
| Alpha: "govulncheck across all three modules" (L46) | **superseded / drift** — CI roda nos 10, todos 0-called | NOW-2 (CODE-3) |
| Additional schemes ML-DSA-44/65/87 behind `signature` (L73-79) | **done** — três schemes live, pins table-driven | shipped (ciclo anterior) |
| PQHD draft tracking (L61-63) | **listado** — commit pinado, sem tags | L-4 |
| BIP-85 alignment w/ Cosmos, PR #26872 (L64-72) | **listado** — afiado: PQHD é o *default* em #26872, ainda aberto/bloqueado | L-1 |
| Additional schemes → SLH-DSA (L76-79) | **listado** — bloqueado em stdlib Go | L-5 |
| ML-KEM (L80-82) | **listado** — parado, fora de escopo | L-6 |
| Multisig / aggregation (L83-84) | **listado** — inalterado | L-8 |
| Ethereum post-quantum (tracking only) (L85-93) | **listado** — decisão carregada | NEXT-2 |
| _(novo)_ Substrate sem guard de scheme (`substrate.go:183-193`) | **new → ✅ resolvido neste PR (#19)** — única lacuna de correção | NOW-1 |
| _(novo)_ `DEPENDENCIES.md` cobre 3 de 10 módulos | **new** | NOW-2 |
| _(novo)_ Caveats Sui/NEAR/Bitcoin em `COMPATIBILITY.md` em drift (SPEC-12/15/16) | **new** | NOW-3 |
| _(novo)_ Copy-paste debt sem helper/gate (7 adapters) | **new** | NEXT-1 |
| _(novo)_ Nota de scheme-split por cadeia (SPEC-17) | **new** | NOW-3 |
| _(novo)_ Typo godoc "Keccac" (`aptos.go:254`) | **new** | NOW-3 |
| _(novo)_ Adapter Sui/NEAR real sobre ML-DSA nativo | **new** (bloqueado) | L-2 / L-3 |

---

## O que mudou vs o plano anterior (diff — ciclo com forte drift)

O plano anterior era em HEAD `4f7a4ba`, **antes** dos adapters #13–#18 — por isso o
drift é grande, não cosmético.

- **Resolvido / caiu:** o **NOW-1 anterior** (varredura multi-scheme de godoc: `errors.go`,
  `doc.go`, `backend.go`, `ROADMAP.md`, `pqhdv010/path.go`) foi inteiramente aplicado —
  o auditor confirma prior-CODE-1..4 todos FIXED. O **NEXT-2 anterior** (seam para o
  caminho backend-unavailable + headroom de cobertura do `wallet`) está **resolvido**:
  `signature` e `wallet` agora estão em **100.0%** (eram 93.8% / 91.4%) via um test seam,
  nenhum pacote perto do piso.
- **Carregado:** o **NEXT-1 anterior** (decisão Ethereum ML-DSA-44 / EIP-8051) continua
  como **NEXT-2** — ainda decisão, ainda gated em draft.
- **Novo neste ciclo (fruto da onda de adapters):**
  - **NOW-1** — guard de scheme ausente no Substrate (CODE-1), a única correção real.
  - **NOW-2** — reescrita de `DEPENDENCIES.md` para 10 módulos (CODE-2/3).
  - **NOW-3** — drift dos caveats de cadeia contra a realidade upstream: **Sui com
    ML-DSA-65 nativo** (SPEC-15) e **NEAR com ML-DSA nativo** (SPEC-16) são sinais de
    convergência genuinamente novos; Bitcoin BIP-360 nominal (SPEC-12); scheme-split
    (SPEC-17).
  - **NEXT-1** — dívida de copy-paste dos sete adapters (CODE-4), nova categoria.
  - **L-2 / L-3 / L-11** — candidatos de adapter real (Sui/NEAR) e o descasamento Aptos,
    todos novos.
- **Re-priorização de manchete:** o plano anterior tinha como manchete "uma varredura
  de doc cosmética" (as pins já estavam travadas). **Este ciclo a manchete é uma
  correção de código real (NOW-1)** — mais substantivo que o anterior, embora ainda
  leve no todo.
- **Trackers (LATER):** L-1 (#26872 re-verificado aberto/bloqueado), L-4 (PQHD),
  L-5 (SLH-DSA), L-6 (ML-KEM), L-7 (FN-DSA), L-8 (multisig), L-9/L-10 (EIPs/ERCs)
  carregados; sem movimento upstream material além da convergência Sui/NEAR.

---

## Questões abertas / decisões do mantenedor (nada descartado em silêncio)

1. **NEXT-1 — helper compartilhado vs gate de consistência.** Extrair um pacote core
   compartilhado (durável, L, torna o guard impossível de esquecer, mas quebra o
   isolamento por-módulo dos adapters) ou adicionar um teste de consistência
   cross-adapter (barato, M, mantém o isolamento)? A dívida já causou o CODE-1 e o drift
   `uint64` vs `int` nos estimadores.
2. **SPEC-16 — nível ML-DSA da NEAR (conflito spec-vs-realidade).** O blog da NEAR
   confirma assinatura ML-DSA nativa em protocolo (Q2-2026) **mas não diz o nível**
   (44/65/87). O caveat atual de `COMPATIBILITY.md` diz "não é key type nativo".
   Mantemos ambos: o doc-fix do NOW-3 reconhece a existência nativa **sem** afirmar
   paridade; um adapter real (L-3) está bloqueado até o nível ser confirmado. _Quão
   longe suavizar o caveat antes de confirmar o nível?_
3. **SPEC-15 — Sui, até onde suavizar.** ML-DSA-65 é nativo em **devnet** (protocol 139);
   testnet já disponível (blog da Sui, 3-dez-2026; FAQ ainda diz "progressing toward
   Testnet") e mainnet "Q1-2027" é alvo de projeto, sem SIP formal encontrado. O NOW-3 suaviza para "não em mainnet ainda"; o adapter real (L-2) espera o
   formato de assinatura estabilizar. _Confirmar: suavizar agora é seguro, mas não
   afirmar mainnet._
4. **L-1 — forma final do #26872.** PR breaking (`!`), ainda bloqueado em duas
   change-requests; nomes de helpers / sentinelas de erro / grafia de `--legacy-bip44`
   lidos da PR viva podem mudar antes do merge, e a própria decisão "PQHD by default"
   pode ser revista. **Não** construir o teste de paridade contra os nomes capturados
   até o merge + release taggeado.
5. **NEXT-2 — adapter Ethereum ML-DSA-44.** Apontar o scheme 200 a um path EIP-8051 agora
   (aceitando alvo Draft + conversão de chave 1312 B → 20.512 B), ou deferir para
   track-only até Review/Last Call? A memória do mantenedor (NEXT-1) favorece deferir.
6. **Vetores de paridade não-201.** Upstream expõe vetores keygen `public_key_sha256`
   mas **nenhum vetor de assinatura** para 200/201/202 — sign/verify fica round-trip-
   testado, não vector-comparado (consistente entre os três schemes, mas digno de nota
   antes de qualquer claim de paridade externa).
7. **SPEC-17 — status do AIP-137 da Aptos.** Fontes divergem entre "Accepted" e
   "proposed"; o estado canônico do ciclo AIP não foi buscado no repo de AIPs neste pass.

---

## Conflitos de sinal explicitados (spec vs código/docs)

- **Sui/NEAR nativo vs caveat "não-nativo" (SPEC-15/16 vs `COMPATIBILITY.md`):** o maior
  conflito deste ciclo. O spec-tracker verificou ML-DSA-65 nativo em Sui devnet e
  assinatura ML-DSA nativa em NEAR; os docs dizem "nenhuma verificação ML-DSA nativa
  existe". É drift real. Resolvido como fix de doc (NOW-3) **com limites**: Sui só em
  devnet/testnet (não mainnet), NEAR com nível não confirmado — não afirmamos paridade.
  Adapters reais ficam em LATER (L-2/L-3) atrás da estabilização de formato.
- **Ethereum scheme (SPEC-7/8 vs `adapters/ethereum`):** o upstream mira ML-DSA-44; o
  adapter implementa ML-DSA-65. Mantidos ambos como a decisão NEXT-2 — "só trocar para
  44" não é default seguro enquanto o EIP-8051 é Draft com encoding de chave divergente.
- Sem outros conflitos. CODE-1 e CODE-4 compartilham raiz (copy-paste) e são encadeados
  (NOW-1 corrige a instância, NEXT-1 a causa), não duplo-contados.

---

## Nota de qualidade de input

Ambos os artefatos upstream estão atuais (re-verificados 2026-12-06 contra HEAD `7cd448d`
e fontes primárias) e mutuamente consistentes. O code-auditor executou e citou cada
verificação do gate nos 10 módulos; o spec-tracker ligou cada afirmação a uma fonte
primária com rótulo de confiança. Nenhuma lacuna crítica para decisão exige re-tasking de
um agente. Confiança agregada: **NOW-1 alta** (bug verificado, S); **NOW-2/NOW-3 alta no
fato / média na redação** (drift verificado; NEAR com nível em aberto); **NEXT-1
verificado** (dívida medida); **NEXT-2 provável** (gated em Draft); **tier LATER
bloqueado upstream por design** — as apostas de convergência mais valiosas (paridade
Cosmos, adapter Sui/NEAR real, Ethereum ML-DSA-44) estão todas externamente bloqueadas,
e é por isso que o ciclo é legitimamente leve.
