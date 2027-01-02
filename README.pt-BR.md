<div align="center">

<img src="assets/linmin-vpn.svg" width="104" alt="Logo do Linmin VPN">

# Linmin VPN

**Um cliente Linux nativo e leve para o [Radmin VPN](https://www.radmin-vpn.com/).**

[English](README.md) · **Português** · [Русский](README.ru.md)

![Linux](https://img.shields.io/badge/platform-Linux-35373b?style=flat-square&logo=linux&logoColor=white)
![Rust](https://img.shields.io/badge/made%20with-Rust-35373b?style=flat-square&logo=rust&logoColor=white)
![Slint](https://img.shields.io/badge/UI-Slint-35373b?style=flat-square)
![License](https://img.shields.io/badge/license-GPL--3.0-4d8eff?style=flat-square)

</div>


<div align="center">

<img src="assets/screenshots/pt-BR/networks.png" width="270" alt="A janela principal: nome e endereço deste computador e três redes com seus membros">
<img src="assets/screenshots/pt-BR/members.png" width="270" alt="O menu de um membro: conversa, ping, testar porta, administrador, remover da rede">
<img src="assets/screenshots/pt-BR/chat.png" width="270" alt="A conversa de uma rede">

</div>

O Radmin VPN só existe oficialmente para Windows. O **Linmin VPN** fala o protocolo dele de forma nativa no Linux, com base no [openrad](https://github.com/gringoestrangeiro/openrad): sem Wine e sem programa do Windows.

É um aplicativo de desktop feito em Rust:

- **Janela e bandeja nativas:** uma janela pequena em Slint e um ícone na bandeja (StatusNotifierItem). Sem terminal.
- **Funciona com amigos no Windows:** criar, entrar e gerenciar redes, aprovar e remover membros e conversar, tudo pela janela.
- **Sem senha a cada início:** um pequeno serviço de rede faz as poucas coisas que exigem root, e nada mais.
- **Pronto para hospedar jogos:** libera o firewall só para a VPN, tem um teste de conexão que diz o que está errado e corrige o que dá, e fecha para os amigos as portas que você escolher.
- **Saídas para problemas:** um relatório para informar bugs, sem nomes nem endereços, e uma identidade nova para este computador, que pode ser desfeita.
- **Nada para baixar:** vem tudo no pacote. Quem já rodava o Radmin pelo Wine mantém o endereço e as redes.
- **Temas:** segue as cores do [wallust](https://github.com/huacnlee/wallust), quando houver.
- **Continua conectado:** depois de suspender, trocar de rede ou cair a conexão, reconecta sozinho.
- **Avisa quem está lá:** uma notificação quando um amigo fica online ou pede para entrar com a janela fechada, e uma marca nos amigos conectados pelos servidores do Radmin em vez de diretamente.
- **Bloquear uma pessoa:** nada do que ela envia chega ao seu computador, em nenhuma rede.
- **Inglês, português do Brasil, espanhol, russo, francês e alemão**, e funciona só pelo teclado e com leitores de tela.

O [SECURITY.md](SECURITY.md) (em inglês) diz o que cada parte pode fazer e o que sai do seu computador.

---

## Requisitos

Para servidores, veja [Instalação em servidor sem interface gráfica](#instalação-em-servidor-sem-interface-gráfica).

- **Linux x86_64 e ARM64** (Wayland ou X11, glibc 2.35+: Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Fedora 36+, Arch). Na versão 1.0,
  a instalação e a inicialização foram conferidas no Ubuntu 22.04 e 24.04, Debian 12, Fedora 43 e Arch.
- **wl-clipboard** (Wayland) ou **xclip** (X11), para copiar endereços.
- **Um agente Polkit gráfico**, que a maioria dos ambientes já tem. No Hyprland, Sway e parecidos, inicie um, como o `polkit-kde-authentication-agent-1`.
- **Bandeja:** qualquer host StatusNotifierItem (KDE, Waybar, Quickshell e a maioria). Não é obrigatória: em um ambiente sem bandeja, como o GNOME puro, fechar a janela deixa a VPN ligada, uma notificação avisa, e abrir o app de novo traz a janela de volta.

---

## Instalação e uso

### Distribuições compatíveis

| Linux em x86_64 ou ARM64 | Instalação |
| --- | --- |
| Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Pop!_OS 22.04+ | Dependências automáticas via APT |
| Fedora 36+ (edições tradicionais) | Dependências automáticas via DNF |
| Arch Linux, Manjaro, EndeavourOS | Dependências automáticas via Pacman |
| NixOS | [Módulo NixOS](#nixos) |
| OpenWrt | [Versão experimental sem interface gráfica](packaging/openwrt/README.md) |

Use uma versão com suporte e repositórios ativos. O cliente gráfico requer
glibc 2.35+, systemd, D-Bus do sistema e `/dev/net/tun`. Em outras distribuições
com glibc e sistemas OSTree, configure as dependências e o serviço separadamente.

### Instalação rápida

Execute como usuário comum com Bash e curl. Confira o [install.sh](install.sh)
antes de executar. Ele pode pedir permissão de administrador para instalar
os pacotes que faltam e configurar o serviço de rede.

```bash
curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
```

O instalador verifica o SHA-256, escolhe `wl-clipboard` no Wayland ou `xclip`
no X11 e instala o cliente em `~/.local`. Usa `sudo` ou `pkexec` para os pacotes
e Polkit para o serviço. Atualizar o serviço pode interromper uma VPN ativa.
Para instalar apenas os arquivos do usuário, troque `| bash` por
`| LINMIN_USER_ONLY=1 bash`.

As [releases](https://github.com/LinCastr/linmin-vpn/releases/latest) também têm um
`.deb` para Debian, Ubuntu e Mint e um `.rpm` gerado no Fedora 43. No Arch, use o
instalador acima ou o [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD).

**Vindo da 0.x:** seu endereço e suas redes são mantidos. Depois de atualizar, desligue
e ligue a VPN, para o serviço em segundo plano da versão antiga ser substituído.

Se a instalação do serviço foi adiada, execute `linmin-vpn install-service`
quando o sistema estiver pronto. Os pacotes da distribuição já incluem o serviço.

### AppImage e Flatpak

No Linux x86_64 ou ARM64, baixe a AppImage e confira o arquivo com o `SHA256SUMS` da
release. Ela usa as mesmas bibliotecas do sistema que o pacote .tar.gz.

```bash
chmod +x "linmin-vpn-$(uname -m).AppImage"
"./linmin-vpn-$(uname -m).AppImage"
```

Sem FUSE, acrescente `--appimage-extract-and-run`. No NixOS, use `appimage-run`.
O [Flatpak experimental](packaging/flatpak/README.md) exige o serviço de rede
no sistema hospedeiro e permite acesso a todos os dispositivos para usar
`/dev/net/tun`.

### NixOS

No Linux x86_64 ou ARM64, rode `nix build` ou `nix run . -- --version` na raiz deste
repositório. Para se conectar à VPN, adicione o Linmin VPN às entradas do
flake do NixOS.

```nix
inputs.linmin-vpn.url = "github:LinCastr/linmin-vpn";
```

Com `outputs = inputs@{ nixpkgs, ... }: ...`, inclua estas duas entradas na
lista `modules` passada para `nixpkgs.lib.nixosSystem`.

```nix
inputs.linmin-vpn.nixosModules.default
{ programs.linmin-vpn.enable = true; }
```

Reconstrua o NixOS para registrar os serviços do sistema e do usuário, a
ativação via D-Bus e as regras do Polkit. O módulo instala os serviços.

### Instalação em servidor sem interface gráfica

O pacote para servidores roda em Linux x86_64 e ARM64 com glibc 2.35+, systemd, D-Bus do
sistema, Polkit, `iproute2` e `/dev/net/tun`. Ele dispensa servidor gráfico e
agente gráfico de autenticação.

No ARM64, substitua `x86_64` por `aarch64` e `amd64` por `arm64` nos nomes de arquivo abaixo.

Em sistemas baseados no Debian, instale o pacote da release com
`sudo apt install ./linmin-vpn-headless_*_amd64.deb` e conceda acesso à conta da
VPN conforme as instruções abaixo.

Baixe `linmin-vpn-headless-x86_64.tar.gz` e seu arquivo `.sha256` de uma release
que os inclua ou [compile o pacote](#compilando-do-código-fonte).
Execute os comandos no diretório que contém os dois arquivos.

```bash
sha256sum -c linmin-vpn-headless-x86_64.tar.gz.sha256 &&
tar -xzf linmin-vpn-headless-x86_64.tar.gz &&
sudo ./linmin-vpn-headless/install.sh
```

Troque `SEU_USUARIO` pela conta Linux que vai usar a VPN. O comando `enable-linger`
mantém a sessão da VPN ativa depois de sair do SSH.

```bash
sudo usermod -aG linmin-vpn SEU_USUARIO
sudo loginctl enable-linger SEU_USUARIO
```

Abra outra sessão SSH com essa conta e use a mesma conta para todos os comandos.

```bash
systemctl --user daemon-reload
linmin-vpn up
linmin-vpn create "Minha VPN"       # No dispositivo que cria a rede
linmin-vpn join "Minha VPN"         # Em outro dispositivo, com a mesma senha
linmin-vpn status
linmin-vpn disconnect "Minha VPN"  # Desconecta essa rede e mantém a inscrição
linmin-vpn connect "Minha VPN"     # Reconecta essa rede
linmin-vpn down                     # Desliga a VPN neste dispositivo
```

Outros dispositivos também podem entrar na rede pelo aplicativo Radmin VPN.
Após reiniciar o servidor, rode `linmin-vpn up` para reconectar. Para ver os
logs, use `journalctl --user -u linmin-vpn-headless-supervisor.service` e
`sudo journalctl -u linmin-vpnd.service`.
No pacote `.deb`, a unidade de usuário se chama `linmin-vpn-supervisor.service`.

### Linha de comando

O Linmin VPN também pode ser controlado sem janela ou por scripts:

```bash
linmin-vpn up             # Conecta e mostra o endereço VPN deste dispositivo
linmin-vpn down           # Desconecta / desliga a VPN
linmin-vpn status         # Mostra a conexão, o endereço VPN, as redes e os membros
linmin-vpn status --json  # Exibe os mesmos campos JSON das versões anteriores
linmin-vpn networks       # Lista as redes e quem está nelas
linmin-vpn networks --ids  # Inclui os IDs das redes para connect e disconnect
linmin-vpn create NAME    # Cria uma rede; pede a senha
linmin-vpn join NAME      # Entra em uma rede; pede a senha
linmin-vpn connect NAME   # Reconecta uma rede da qual você participa
linmin-vpn disconnect NAME  # Desconecta uma rede sem sair dela
linmin-vpn leave NAME     # Sai de uma rede
linmin-vpn block PERSON   # Bloqueia tudo que vem dela, por nome ou endereço (unblock desfaz)
linmin-vpn check          # Descobre o que impede os jogos de conectar
linmin-vpn tune           # Corrige o que dá e testa de novo
linmin-vpn report         # Relatório para informar bugs, sem nomes nem endereços
linmin-vpn reset-radmin --new-identity  # Endereço novo e sem redes (undo-reset volta)
linmin-vpn install-service  # Instala o serviço de rede (remove-service desfaz)
linmin-vpn --tray         # Inicia direto na bandeja
linmin-vpn --help         # Todos os comandos
```

Em scripts, use `linmin-vpn status --json` e leia `networks[].nodes` para listar os membros de
cada rede. `networks` é `null` enquanto os dados das redes não estão disponíveis.
Membros offline continuam na lista, e quem participa de várias redes aparece
em cada uma delas. O campo legado `peers` lista pares observados pelo kernel
quando disponíveis e fica vazio no backend nativo.

`create` e `join` também leem a senha pela entrada padrão, para scripts. Ela nunca é
um argumento, porque qualquer usuário do computador consegue vê-los.

A opção `network.port_mapping` é reservada para compatibilidade com arquivos de
configuração existentes.

---

## Compilando do código-fonte

Você precisa do **Rust** (a versão do `rust-toolchain.toml`, que o rustup pega sozinho) e dos cabeçalhos do fontconfig e do xkbcommon.

```bash
git clone https://github.com/LinCastr/linmin-vpn.git
cd linmin-vpn
packaging/build.sh       # target/release/linmin-vpn, linmin-supervisor, linmin-vpnd
packaging/bundle.sh      # dist/linmin-vpn-x86_64.tar.gz
```

`cargo test --workspace` roda os testes.

Para compilar o pacote de servidor, use a mesma versão do Rust e um compilador C.
Os cabeçalhos do fontconfig e do xkbcommon só são necessários para o pacote gráfico.
O Dockerfile de release compila no Ubuntu 22.04 para manter o requisito mínimo de glibc 2.35.

```bash
packaging/build.sh --no-default-features --target-dir target/headless
packaging/bundle-headless.sh  # dist/linmin-vpn-headless-x86_64.tar.gz
```

### macOS (experimental)

Existe uma [beta](https://github.com/LinCastr/linmin-vpn/releases/tag/macos-beta-1) para macOS 11 ou mais novo
(confirmada funcionando em um MacBook Air M5 na [issue #25](https://github.com/LinCastr/linmin-vpn/issues/25)).
`packaging/macos/build.sh` gera `dist/linmin-vpn-macos.zip` em um Mac.
A Apple não assinou o app, então o macOS recusa uma cópia baixada até você rodar
`xattr -dr com.apple.quarantine "Linmin VPN.app"`.

Ainda não tem: ícone na barra de menus (fechar a janela deixa a VPN ligada), envio das
buscas de LAN para a VPN, a lista de programas na verificação de conexão e atualização pelo
próprio app. O firewall do macOS decide por programa, então permita cada jogo quando ele perguntar.
Se você tem um Mac e quer testar, escreva na [issue #20](https://github.com/LinCastr/linmin-vpn/issues/20).

---

## Agradecimentos e créditos

- **[openrad](https://github.com/gringoestrangeiro/openrad):** a implementação do protocolo em Rust (MIT), incluída em `crates/openrad` com mudanças.
- **[Baptiste Rajaut (radmin-vpn-linux)](https://github.com/baptisterajaut/radmin-vpn-linux):** rodava o Radmin no Linux pelo Wine, base das versões anteriores deste app.
- **[Slint](https://slint.dev/):** o toolkit nativo e leve da interface.

---

## Aviso legal e marcas

O Linmin VPN é um projeto de código aberto, independente e comunitário da organização [LinCastr](https://github.com/LinCastr), e **não** é afiliado, endossado nem patrocinado pela **Famatech Corp.**

*Radmin* e *Radmin VPN* são marcas registradas da Famatech Corp. O Linmin VPN não inclui nem executa nenhum binário da Famatech.

---

## Licença

GPL-3.0-or-later. Veja [LICENSE](LICENSE).
