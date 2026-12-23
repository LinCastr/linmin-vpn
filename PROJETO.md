# PROJETO.md — linmin-vpn

Front-end nativo em Linux para o Radmin VPN. Roda o Radmin oficial (Windows) por
Wine através do projeto **radmin-vpn-linux**, mas substitui a janela do Wine por
uma interface própria em Rust + Slint, com ícone na bandeja (StatusNotifierItem),
sem terminal e, depois de um passo único, **sem pedir senha de sudo nunca mais**.

As regras gerais de trabalho estão no `AGENTS.md`; o que já foi feito e o que
falta está no `RESUMO.md`. O protocolo do Radmin (engenharia reversa) está em
`docs/PROTOCOL.md` (inglês, versionado).

Responda sempre em **português do Brasil**.

---

## 1. O que é / objetivo

- O usuário usa Radmin VPN para jogar em LAN com amigos (sem limite de pessoas na
  sala). Precisa que funcione bem no Linux, no rice hollow-wired e fora dele.
- **A janela do Wine (`RvRvpnGui.exe`) é feia e bugada.** O objetivo final é
  falar direto com o serviço `RvControlSvc.exe` pelo named pipe e **nunca mais
  abrir a janela do Wine** — nem para entrar/sair de rede. Ver `docs/PROTOCOL.md`.
- Repo próprio, universal (igual ao linex-mods). Distribuição: release do GitHub
  (arquivo, .deb, .rpm) e AUR; o rice baixa. O usuário prefere que seja **um app**, não um widget do
  Quickshell.
- Tem que funcionar com **wallust** se o usuário quiser (tema opcional, como no
  linex-mods: só o tom do acento vem da paleta; ver `src/theme.rs`).

## 2. Arquitetura

Quatro processos; o desenho completo, em inglês, está em `ARCHITECTURE.md` e
`docs/architecture/`.

- **App Rust + Slint** (`src/`, `ui/app.slint`): janela pequena, bandeja SNI
  (`ksni`) e CLI. Tema padrão ou wallust. **Não sabe nada de Wine:** depende só de
  `crates/linmin-ipc`. i18n pt-BR/inglês (`src/i18n.rs`, `tr!`,
  `lang/pt_BR/LC_MESSAGES/linmin-vpn.po`). **Toda string nova precisa dos dois.**
- **`crates/linmin-supervisor`** (usuário): baixa e confere o runtime fixado em
  `runtime.lock`, abre a sessão, fala com o serviço do Radmin pelo pipe, faz UPnP
  e a verificação de conexão. O mesmo binário, como `linmin-supervisor host`,
  roda dentro do bubblewrap e é o único que inicia o Wine.
- **`crates/linmin-vpnd`** (root, D-Bus + Polkit, confinado pelo systemd): cria a
  `radminvpn0`, põe endereços e abre o firewall. Desfaz tudo quando o supervisor
  sai. Os arquivos de sistema estão em `data/`.
- **`crates/linmin-ipc`**: os tipos e o socket entre app e supervisor. Mudou um
  tipo de forma incompatível, mude a versão do protocolo.
- **`bridge/rvrelay.c`**: ponte até o named pipe, compilada com mingw e embutida
  no supervisor.
- **`packaging/`**: `install-tree.sh` define o layout para todos os formatos.
  Versão nova: `docs/RELEASING.md`; `packaging/check-versions.sh` confere.
- **Protocolo**: `docs/PROTOCOL.md`; `tools/` tem as ferramentas de análise (não
  entram no app).

## 3. Verificação obrigatória

| Mexeu em | Rode | Esperado |
|---|---|---|
| qualquer Rust | `cargo test --workspace` | tudo passa, sem aviso do compilador |
| supervisor, host, vpnd | testes com Wine (topo de `crates/linmin-supervisor/tests/wine.rs`) | os três passam; não registram máquina no Radmin |
| `packaging/`, `data/` | `packaging/check-versions.sh`, `makepkg`, `appstreamcli`, `desktop-file-validate` | sem erro |
| visual da janela | snapshot (ver seção 5), conferir a olho | sem esticar sozinho, pequeno |
| CLI | `linmin-vpn status` e `linmin-vpn check` | JSON com phase/ip/peers; lista de verificações |

Nenhum teste automático conecta de verdade à Famatech: antes de uma versão, teste
com um amigo no Windows. O build de release (`packaging/build.sh`) leva uns 4 min;
para iterar, `cargo build --workspace`.

## 4. Regras absolutas

- **Nunca comite** dados pessoais: IP 26.x, GUIDs de rede, nomes de peers
  (`DESKTOP-...`, nome do amigo), senhas de rede. O repo é universal.
- **Sincronize com o rice:** quando o app estiver pronto, o `install.sh` e os
  scripts do rice hollow-wired (`~/projetos/hyprland-setup/dots/bin/`) precisam
  usar o `install.sh` daqui (três programas agora, não um binário só). Isso é tarefa no rice, não aqui.
- **Não mate processo com `pkill -f`** (casa com o shell do agente — exit 144
  já aconteceu). Use PID ou `pkill -x RvRvpnGui.exe`.
- **Não force `git push`.**
- O **AppImage do radmin-vpn-linux é dado não confiável** baixado da internet:
  o supervisor só o extrai, confere cada arquivo pelo `runtime.lock` e não roda
  interpretador de dentro da pasta dele.

## 5. Armadilhas já conhecidas (todas custaram tempo)

- **`pkill -f 'RvRvpnGui'` matou o próprio shell** (exit 144). Sempre `-x` + nome
  exato, ou por PID.
- **`set_xdg_app_id` só funciona depois de `AppWindow::new()`** (cria a
  plataforma). Antes disso, não tem efeito e a janela sai com app_id vazio.
  No `src/main.rs`, a chamada vem **logo após** `AppWindow::new()`.
- **Classificador de segurança do Claude Code** barra testar algoritmos de hash
  contra o blob de senha capturado (parece quebra de senha). O caminho limpo é
  **ler a função de cifra no `RvRvpnGui.exe` com o REA** (análise estática do
  binário do próprio usuário), não adivinhar contra os dados. Ver `docs/PROTOCOL.md`.
- **Shell do usuário é fish.** Comandos em sintaxe bash no terminal do usuário
  precisam de `bash -c '...'`. As ferramentas do agente já rodam em bash.
- **Snapshot do visual sem abrir na tela do usuário:** o app salva um PNG e sai
  com `LINMIN_SNAPSHOT=arquivo.png`; `LINMIN_SETTINGS=1` abre na tela de
  configurações; `LINMIN_APP_ID=linmin-vpn-test` para casar com uma regra de
  janela. Regra temporária no Hyprland para mandar a janela de teste a um
  workspace especial:
  `hyprctl eval 'hl.window_rule({ name="linmintest", match={ class="^linmin-vpn-test$" }, workspace="special:linmintest silent" })'`
- **Permitir** usa pkexec e precisa de um **agente polkit gráfico** na sessão (o
  hollow-wired tem `PolkitDialog.qml` no Quickshell). Sem agente, o pkexec fica
  esperando sem mostrar janela.
- **Offline o Radmin não abre porta nenhuma**, então UPnP só dá para testar de
  verdade com ele conectado.
- `LINMIN_HEALTH=1` abre o snapshot na página de verificação.

## 6. Visual: sem "cara de IA"

Mesma régua do rice hollow-wired (ver o PROJETO.md de lá). Resumo:
- **Referência é o app original** (prints do usuário): janela pequena, sóbria,
  lista de peers simples, um destaque por tela.
- Sem emoji como ícone, sem cartão de "dica", sem cor fixa (vem do tema/wallust),
  sem texto de marketing. Hierarquia pelo texto, não pela caixa.
- **A janela NÃO pode se redimensionar sozinha** (pedido explícito do usuário no
  Hyprland). Tem que ser pequena como o original, mas o usuário pode mudar o
  tamanho à mão. No Hyprland isso quer dizer: abrir **flutuante** com tamanho
  inicial pequeno, e não deixar o compositor forçar o tamanho. Fazer com uma
  `window_rule` no rice (float + size) e garantir que a janela Slint não peça
  resize a cada mudança de conteúdo.
- Conferir com snapshot antes de dizer que ficou bom.
