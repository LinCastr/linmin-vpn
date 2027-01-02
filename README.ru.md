<div align="center">

<img src="assets/linmin-vpn.svg" width="104" alt="Логотип Linmin VPN">

# Linmin VPN

**Лёгкий нативный Linux-клиент для [Radmin VPN](https://www.radmin-vpn.com/).**

[English](README.md) · [Português](README.pt-BR.md) · **Русский**

![Linux](https://img.shields.io/badge/platform-Linux-35373b?style=flat-square&logo=linux&logoColor=white)
![Rust](https://img.shields.io/badge/made%20with-Rust-35373b?style=flat-square&logo=rust&logoColor=white)
![Slint](https://img.shields.io/badge/UI-Slint-35373b?style=flat-square)
![License](https://img.shields.io/badge/license-GPL--3.0-4d8eff?style=flat-square)

</div>


<div align="center">

<img src="assets/screenshots/ru/networks.png" width="270" alt="Главное окно: имя и адрес этого компьютера и три сети с их участниками">
<img src="assets/screenshots/ru/members.png" width="270" alt="Меню участника: чат, ping, проверка порта, права администратора, исключение из сети">
<img src="assets/screenshots/ru/chat.png" width="270" alt="Чат сети">

</div>

Официально Radmin VPN существует только для Windows. **Linmin VPN** работает с его протоколом нативно в Linux на базе [openrad](https://github.com/gringoestrangeiro/openrad): без Wine и без Windows-программ.

Это лаконичное настольное приложение на Rust:

- **Нативное окно и трей:** компактное окно на Slint и значок в системном трее (StatusNotifierItem). Без терминала.
- **Работает с друзьями на Windows:** создание, подключение и управление сетями, одобрение и исключение участников, а также чат — всё прямо из окна приложения.
- **Без пароля при каждом запуске:** небольшая сетевая служба выполняет лишь те немногие действия, которым нужны права root, и ничего лишнего.
- **Готово к запуску игровых серверов:** открывает межсетевой экран только для VPN, проверяет соединение и исправляет то, что можно исправить, а выбранные вами порты закрывает от друзей.
- **Инструменты на случай неполадок:** отчёт для баг-репортов без имён и адресов, а также сброс идентификатора этого компьютера с возможностью отката.
- **Ничего не нужно докачивать:** всё уже в пакете. Компьютер, на котором раньше работал Radmin через Wine, сохранит свой адрес и сети.
- **Темы оформления:** при наличии подхватывает цвета из [wallust](https://github.com/huacnlee/wallust).
- **Всегда остаётся на связи:** после сна, смены сети или обрыва соединения переподключается само.
- **Показывает, кто в сети:** уведомляет, когда друг появляется в сети или просится в неё при закрытом окне, и отмечает друзей, подключённых через серверы Radmin вместо прямого соединения.
- **Блокировка пользователя:** ничего из того, что он отправляет, не дойдёт до вашего компьютера ни в одной сети.
- **Английский, бразильский португальский, испанский, русский, французский и немецкий языки**, а также полноценная работа с одной клавиатуры и со скринридерами.

В [SECURITY.md](SECURITY.md) (на английском) описано, что может делать каждый компонент и какие данные покидают ваш компьютер.

---

## Требования

Для серверов см. [Установка на сервер без графического интерфейса](#установка-на-сервер-без-графического-интерфейса).

- **Linux x86_64 и ARM64** (Wayland или X11, glibc 2.35+ — Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Fedora 36+, Arch). Установка и запуск сборки 1.0 проверены на Ubuntu 22.04 и 24.04, Debian 12, Fedora 43 и Arch.
- **wl-clipboard** (Wayland) или **xclip** (X11) — для копирования адресов.
- **Графический агент Polkit**, который уже есть в большинстве окружений рабочего стола. В Hyprland, Sway и подобных окружениях запустите его самостоятельно, например `polkit-kde-authentication-agent-1`.
- **Трей:** любой хост StatusNotifierItem (KDE, Waybar, Quickshell и большинство других). Он не обязателен: в окружении без трея, например в стандартном GNOME, закрытие окна оставляет VPN включённым, об этом сообщает уведомление, а повторный запуск приложения возвращает окно.

---

## Установка и использование

### Поддерживаемые дистрибутивы

| Linux на x86_64 или ARM64 | Способ установки |
| --- | --- |
| Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Pop!_OS 22.04+ | Автоматическая установка зависимостей через APT |
| Fedora 36+ (обычные редакции) | Автоматическая установка зависимостей через DNF |
| Arch Linux, Manjaro, EndeavourOS | Автоматическая установка зависимостей через Pacman |
| NixOS | [Модуль NixOS](README.md#nix-and-nixos) |
| OpenWrt | [Отдельная экспериментальная сборка без графического интерфейса](packaging/openwrt/README.md) |

Используйте поддерживаемую версию ОС с действующими репозиториями. Для графического клиента нужны glibc 2.35+, systemd, системная шина D-Bus и `/dev/net/tun`. В других дистрибутивах с glibc и системах на базе OSTree зависимости и сетевую службу нужно настроить отдельно.

### Быстрая установка

Запустите команду от обычного пользователя. Понадобятся Bash и curl. Перед запуском ознакомьтесь с [install.sh](install.sh). Скрипт может запросить права администратора для установки недостающих пакетов и сетевой службы.

```bash
curl -fsSL https://raw.githubusercontent.com/LinCastr/linmin-vpn/main/install.sh | bash
```

Скрипт проверяет SHA-256, выбирает `wl-clipboard` для Wayland или `xclip` для X11 и устанавливает клиент в `~/.local`. Для установки пакетов используется `sudo` или `pkexec`, для сетевой службы — Polkit. Обновление службы может прервать активное VPN-соединение.

Чтобы установить только пользовательские файлы, замените `| bash` на `| LINMIN_USER_ONLY=1 bash`.

В [релизах](https://github.com/LinCastr/linmin-vpn/releases/latest) также есть `.deb` для Debian, Ubuntu и Mint и `.rpm`, собранный на Fedora 43. На Arch используйте установщик выше или [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD).

**При обновлении с 0.x:** ваш адрес и сети сохранятся. После обновления выключите и снова включите VPN, чтобы фоновая служба старой версии была заменена.

Если установку службы пришлось отложить, после настройки системы выполните `linmin-vpn install-service`. Пакеты дистрибутивов уже содержат службу.

### AppImage и Flatpak

На Linux x86_64 или ARM64 скачайте AppImage для своей архитектуры и сверьте контрольную сумму с `SHA256SUMS` из того же релиза. Для запуска нужны те же системные библиотеки, что и для версии из архива.

```bash
chmod +x "linmin-vpn-$(uname -m).AppImage"
"./linmin-vpn-$(uname -m).AppImage"
```

Без FUSE добавьте параметр `--appimage-extract-and-run`. На NixOS используйте `appimage-run`.
Для [экспериментального Flatpak](packaging/flatpak/README.md) установите сетевую службу в основной системе. Для работы с `/dev/net/tun` приложение получает доступ ко всем устройствам.

### Установка на сервер без графического интерфейса

Серверный архив работает на x86_64 и ARM64 Linux с glibc 2.35+, systemd, системной шиной D-Bus, Polkit, `iproute2` и `/dev/net/tun`. Графический сервер и графический агент аутентификации не требуются.

На ARM64 замените в именах файлов ниже `x86_64` на `aarch64`, а `amd64` на `arm64`.

В системах на базе Debian пакет из релиза `linmin-vpn-headless_*_amd64.deb` можно установить командой `sudo apt install ./linmin-vpn-headless_*_amd64.deb`. Затем выдайте доступ учётной записи VPN, как показано ниже.

Скачайте `linmin-vpn-headless-x86_64.tar.gz` и его файл `.sha256` из релиза, в котором они есть, или [соберите архив из исходного кода](#сборка-из-исходного-кода). Выполните команды ниже в каталоге с обоими файлами.

```bash
sha256sum -c linmin-vpn-headless-x86_64.tar.gz.sha256 &&
tar -xzf linmin-vpn-headless-x86_64.tar.gz &&
sudo ./linmin-vpn-headless/install.sh
```

Замените `YOUR_USER` на учётную запись Linux, которой будет принадлежать идентификатор VPN и из-под которой будет запускаться CLI. Включение linger позволяет сеансу VPN продолжать работу после выхода из SSH.

```bash
sudo usermod -aG linmin-vpn YOUR_USER
sudo loginctl enable-linger YOUR_USER
```

Откройте новый SSH-сеанс под этой учётной записью. Используйте одну и ту же учётную запись для всех команд, чтобы они работали с общим идентификатором VPN и сетями.

```bash
systemctl --user daemon-reload
linmin-vpn up
linmin-vpn create "My VPN"       # На устройстве, создающем сеть
linmin-vpn join "My VPN"         # На другом устройстве, с тем же паролем
linmin-vpn status
linmin-vpn disconnect "My VPN"  # Отключить эту сеть, не выходя из неё
linmin-vpn connect "My VPN"      # Снова подключить эту сеть
linmin-vpn down                  # Выключить VPN на этом устройстве
```

Другие устройства также могут подключиться к сети через настольное приложение Radmin VPN. После перезагрузки выполните `linmin-vpn up`, чтобы подключиться снова. Для просмотра журналов служб используйте `journalctl --user -u linmin-vpn-headless-supervisor.service` и `sudo journalctl -u linmin-vpnd.service`. В пакете `.deb` пользовательский юнит называется `linmin-vpn-supervisor.service`.

### Интерфейс командной строки

Linmin VPN также можно управлять без графического окна и из скриптов:

```bash
linmin-vpn up             # Подключиться и вывести VPN-адрес этого устройства
linmin-vpn down           # Отключиться / выключить VPN
linmin-vpn status         # Показать состояние подключения, VPN-адрес, сети и участников
linmin-vpn status --json  # Вывести те же поля JSON, что и в прошлых версиях
linmin-vpn networks       # Показать список сетей и их участников
linmin-vpn networks --ids  # Включить ID сетей для команд connect и disconnect
linmin-vpn create NAME    # Создать сеть; запросит пароль
linmin-vpn join NAME      # Войти в сеть; запросит пароль
linmin-vpn connect NAME   # Снова подключить сеть, в которой вы состоите
linmin-vpn disconnect NAME  # Отключить одну сеть, не выходя из неё
linmin-vpn leave NAME     # Покинуть сеть
linmin-vpn block PERSON   # Заблокировать всё от пользователя по имени или адресу (unblock отменяет)
linmin-vpn check          # Выяснить, что мешает играм подключиться
linmin-vpn tune           # Исправить всё, что возможно, и проверить снова
linmin-vpn report         # Вывести отчёт для баг-репортов без имён и адресов
linmin-vpn reset-radmin --new-identity  # Новый адрес и чистый список сетей (undo-reset возвращает прежнее)
linmin-vpn install-service  # Установить сетевую службу (remove-service удаляет её)
linmin-vpn --tray         # Запустить сразу свёрнутым в трей
linmin-vpn --help         # Все команды
```

В скриптах используйте `linmin-vpn status --json` и читайте `networks[].nodes`, чтобы получить список участников каждой сети. Поле `networks` равно `null`, пока данные об участии в сетях недоступны. Участники не в сети всё равно отображаются, а участник, состоящий в нескольких сетях, присутствует в каждой из них. Устаревшее поле верхнего уровня `peers` служит резервным списком узлов со стороны ядра и остаётся пустым в нативном бэкенде.

Команды `create` и `join` также читают пароль со стандартного ввода — это удобно для скриптов. Пароль никогда не передаётся аргументом командной строки, так как аргументы видны любому пользователю системы.

Параметр `network.port_mapping` зарезервирован для совместимости с существующими файлами конфигурации.

---

## Сборка из исходного кода

Вам понадобится **Rust** (версия указана в `rust-toolchain.toml`, rustup подтянет её сам), а также заголовочные файлы `fontconfig` и `xkbcommon`.

```bash
git clone https://github.com/LinCastr/linmin-vpn.git
cd linmin-vpn
packaging/build.sh       # target/release/linmin-vpn, linmin-supervisor, linmin-vpnd
packaging/bundle.sh      # dist/linmin-vpn-x86_64.tar.gz
```

`cargo test --workspace` запускает тесты.

Чтобы собрать серверный архив, нужна та же версия Rust и компилятор C. Заголовочные файлы `fontconfig` и `xkbcommon` требуются только для графической сборки. Релизный Dockerfile собирает пакет на Ubuntu 22.04, чтобы сохранить минимальное требование glibc 2.35.

```bash
packaging/build.sh --no-default-features --target-dir target/headless
packaging/bundle-headless.sh  # dist/linmin-vpn-headless-x86_64.tar.gz
packaging/deb/build.sh --headless  # dist/linmin-vpn-headless_*_amd64.deb
```

---

## Благодарности

- **[openrad](https://github.com/gringoestrangeiro/openrad):** реализация протокола на Rust (MIT), включённая в `crates/openrad` с изменениями.
- **[Baptiste Rajaut (radmin-vpn-linux)](https://github.com/baptisterajaut/radmin-vpn-linux):** запуск Radmin в Linux через Wine, на котором были основаны ранние версии этого приложения.
- **[Slint](https://slint.dev/):** лёгкий нативный GUI-инструментарий, на котором построен интерфейс.

---

## Отказ от ответственности и товарные знаки

Linmin VPN — независимый проект с открытым исходным кодом, развиваемый сообществом в организации [LinCastr](https://github.com/LinCastr); он **не** связан с **Famatech Corp.**, не одобрен и не спонсируется ею.

*Radmin* и *Radmin VPN* являются зарегистрированными товарными знаками Famatech Corp. Linmin VPN не включает в себя и не запускает никакие бинарные файлы Famatech.

---

## Лицензия

GPL-3.0-or-later. Подробности см. в [LICENSE](LICENSE).
