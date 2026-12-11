<p align="center">
  <img src="https://raw.githubusercontent.com/Runnin4ik/dpi-detector/main/images/logo.jpg" width="100%">
  <br>
  <i>“自由互联网渐暗地平线上的灯塔”</i><br>
  穿越数字暮色。灯塔守护者 <a href="https://github.com/Runnin4ik"><b>Runni</b></a>
</p>

# 🔍 DPI Detector
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-ready-brightgreen.svg)](https://github.com/Runnin4ik/dpi-detector/pkgs/container/dpi-detector)
[![Telegram](https://img.shields.io/badge/Telegram-2CA5E0.svg?logo=telegram&logoColor=white)](https://t.me/DPI_detector)

## 🇨🇳 中文汉化版说明

本仓库是 [Runnin4ik/dpi-detector](https://github.com/Runnin4ik/dpi-detector) 的中文汉化版，对应上游版本 **v4.2.4**，遵循 **MIT 协议**。程序的界面与菜单、检测过程、检测结果、帮助信息和错误提示已完整汉化为简体中文。

汉化版 EXE 请在本仓库的 **Releases** 中下载；如果 Releases 中暂无对应文件，也可以按照本文末尾的[自行编译汉化版](#-自行编译汉化版)说明，从本仓库源码自行编译。

> [!IMPORTANT]
> 下方原文的下载表，以及 Windows / Linux / macOS / Docker / Python 等章节中指向 `Runnin4ik/dpi-detector` 的链接和命令，均为**上游原版（俄文界面）**，保留仅供对照和溯源，**请勿误下为汉化版**。需要中文界面时，请使用本仓库 Releases 中的汉化版，或从本仓库源码运行 / 编译。

一款用于分析俄罗斯流量审查的工具：检测并分类针对网站、托管服务商和 CDN 的封锁（TCP16–20 封锁），以及运营商的 DNS 篡改。

> <b>这个工具对你有帮助吗？点个 ⭐ 作为“谢谢”吧！</b>  
> 🕊️ 欢迎来我们的 <a href="https://t.me/DPI_detector">Telegram 群聊</a>

## 📥 下载（上游原版）

> ⚠️ **注意：下表链接均为上游原版（俄文界面），不是汉化版。** 汉化版请从本仓库的 Releases 下载，或按文末说明自行编译。

<div align="left">
<table>
    <thead align="left">
        <tr>
            <th>操作系统 / 平台</th>
            <th>上游原版预编译包（俄文界面）</th>
        </tr>
    </thead>
    <tbody align="left">
        <tr>
            <td><b>🪟 Windows</b></td>
            <td>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_win10.exe"><img src="https://img.shields.io/badge/Windows_10_/_11-x64-0078d7.svg?logo=windows&logoColor=white" alt="Windows 10/11"></a>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_win7.exe"><img src="https://img.shields.io/badge/Windows_7_/_8-Legacy-00a4ef.svg?logo=windows&logoColor=white" alt="Windows 7/8"></a>
            </td>
        </tr>
        <tr>
            <td><b>🐧 Linux</b></td>
            <td>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_linux_x86_64"><img src="https://img.shields.io/badge/Linux-x86__64-f84e29.svg?logo=linux&logoColor=white" alt="Linux x86_64"></a>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_linux_arm64"><img src="https://img.shields.io/badge/Linux-ARM64-168039.svg?logo=linux&logoColor=white" alt="Linux ARM64"></a>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_linux_armv7"><img src="https://img.shields.io/badge/Linux-ARMv7-45bf55.svg?logo=linux&logoColor=white" alt="Linux ARMv7"></a>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_linux_x86"><img src="https://img.shields.io/badge/Linux-x86_32bit-FF9966.svg?logo=linux&logoColor=white" alt="Linux x86"></a>
            </td>
        </tr>
        <tr>
            <td><b>🍎 macOS</b></td>
            <td>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_macos_arm64"><img src="https://img.shields.io/badge/Apple_Silicon-M1--M4-000000.svg?logo=apple&logoColor=white" alt="macOS Apple Silicon"></a>
                <a href="https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_macos_intel"><img src="https://img.shields.io/badge/Intel-x86__64-555555.svg?logo=apple&logoColor=white" alt="macOS Intel"></a>
            </td>
        </tr>
        <tr>
            <td><b>📱 Android (Termux)</b></td>
            <td>
                <a href="#-android-termux">查看说明</a>
            </td>
        </tr>
        <tr>
            <td><b>📲 iOS (a-Shell)</b></td>
            <td>
                <a href="#-ios-a-shell">查看说明</a>
            </td>
        </tr>
        <tr>
            <td><b>🐳 Docker</b></td>
            <td>
                <a href="#-docker">查看说明</a>
            </td>
        </tr>
    </tbody>
</table>
</div>

![结果示例（上游原版截图）](https://raw.githubusercontent.com/Runnin4ik/dpi-detector/main/images/screenshot.png)

## 🎯 功能

- **TCP 16–20KB 封锁** — 检测在传输 14–34KB 后，与 CDN 和托管服务商的连接被切断的情况
- **为托管服务商 / CDN 的 AS 筛选可用的白名单 SNI**
- **检测被封锁网站的可用性** — 测试 TLS 1.2、TLS 1.3 和 HTTP
- **DNS 检测** — 发现 UDP/53 劫持、IP 地址被替换为封锁提示页地址，以及 DoH/DoT 被封锁的情况
- **错误分类** — 区分 TCP RST、Connection Abort（连接中止）、
  Handshake/Read Timeout（握手/读取超时）、TLS MITM、SNI 封锁等
- **灵活配置** — 可直接在菜单中设置超时时间、自定义域名列表、DNS 服务器、
  IPv4/IPv6 以及并发数（1/5/20/50/100）

> [!WARNING]  
> 如果你正在运行绕过封锁的工具（例如 zapret 或 GoodbyeDPI），测试结果会被扭曲。要了解运营商过滤的真实状态，请在检测前关闭这些工具，或者确保它们工作在处理全部数据包的模式（ALL 模式），而不是仅按列表处理。

## 🐋 Docker

> ⚠️ 本节镜像为上游原版（俄文界面）。汉化版请从本仓库源码运行或自行编译，见文末说明。

### 快速开始
Docker 会在启动前检查更新并下载最新版本：
```bash
docker run --rm -it --pull=always ghcr.io/runnin4ik/dpi-detector:latest
```

### Web 界面
```bash
docker run -d --name dpi-detector-web -p 7681:7681 --restart unless-stopped ghcr.io/runnin4ik/dpi-detector:web
```
在浏览器中打开：**`http://<服务器IP>:7681`** 或 **`http://localhost:7681`**

## 🐍 Python 3.8+
**依赖要求：** httpx[socks,http2]>=0.28.1, rich>=14.3.2, PyYAML>=6.0.3

> ⚠️ 下面克隆的是上游原版仓库（俄文界面）。如需中文界面，请改为克隆本汉化版仓库后按相同步骤安装依赖、运行。

**安装：**
```bash
# 手动下载并解压压缩包，或者：
git clone https://github.com/Runnin4ik/dpi-detector.git
cd dpi-detector
python -m pip install -r requirements.txt
```

**运行：**
```bash
python dpi_detector.py
# 或带参数运行
python dpi_detector.py -t 2 -d discord.com -p socks5://127.0.0.1:1080
```

## 🪟 Windows

> ⚠️ 本节命令下载的是上游原版（俄文界面）。汉化版 EXE 请从本仓库的 Releases 下载，或按文末说明自行编译。

在 PowerShell 中用一条命令快速下载并运行：
```powershell
curl.exe -fL -o dpi_detector.exe https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_win10.exe; if ($LASTEXITCODE -eq 0) { .\dpi_detector.exe }
```
*或者从[上方的下载表（上游原版）](#-下载上游原版)下载 `.exe` 文件，双击运行。*

## 🐧 Linux

> ⚠️ 本节命令下载的是上游原版（俄文界面）。汉化版请从本仓库的 Releases 下载，或按文末说明自行编译。

一条命令快速下载并运行：

**x86_64 (AMD / Intel):**
```bash
curl -fsSLO https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_linux_x86_64 && chmod +x dpi_detector_v4.2.4_linux_x86_64 && ./dpi_detector_v4.2.4_linux_x86_64
```

**ARM64 (Raspberry Pi 3–5, Orange Pi, ARM VPS):**
```bash
curl -fsSLO https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_linux_arm64 && chmod +x dpi_detector_v4.2.4_linux_arm64 && ./dpi_detector_v4.2.4_linux_arm64
```

## 🍎 macOS

> ⚠️ 本节命令下载的是上游原版（俄文界面）。汉化版请从本仓库的 Releases 下载，或按文末说明自行编译。

一条命令快速下载并运行（同时解除隔离标记）：

**Apple Silicon (M1–M4):**
```bash
curl -fsSLO https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_macos_arm64 && chmod +x dpi_detector_v4.2.4_macos_arm64 && xattr -cr dpi_detector_v4.2.4_macos_arm64 && ./dpi_detector_v4.2.4_macos_arm64
```

**Intel:**
```bash
curl -fsSLO https://github.com/Runnin4ik/dpi-detector/releases/download/v4.2.4/dpi_detector_v4.2.4_macos_intel && chmod +x dpi_detector_v4.2.4_macos_intel && xattr -cr dpi_detector_v4.2.4_macos_intel && ./dpi_detector_v4.2.4_macos_intel
```
*（该应用未经公证：`xattr -cr` 用于解除 macOS 对运行的系统隔离）*

## 📲 iOS (a-Shell)

运行需要终端 **a-Shell mini**（[App Store](https://apps.apple.com/us/app/a-shell-mini/id1543537943?l=ru)）。

> ⚠️ **在俄罗斯的可用性：** a-Shell mini 可能无法在俄罗斯区的 App Store 中下载。

> ⚠️ 下面克隆的是上游原版仓库（俄文界面）。如需中文界面，请改为克隆本汉化版仓库。

#### 安装与运行

```bash
lg2 clone https://github.com/Runnin4ik/dpi-detector.git
```

```bash
cd dpi-detector.git
```

```bash
pip install -r requirements.txt
```

然后关闭应用，将手机切换为横屏模式，再重新打开 a-Shell。

```bash
python dpi_detector.py -t 123 --batch
```

> ⚠️ **交互模式在 a-Shell 中无法使用** — 请带参数运行：用 `-t` 指定需要的测试，并加上 `--batch`。

## 📱 Android (Termux)

运行需要终端 **Termux**。  
> ⚠️ Termux 只能从 **[F-Droid](https://f-droid.org/packages/com.termux/)** 或 **[GitHub Releases](https://github.com/termux/termux-app/releases)** 安装（Google Play 上的版本已过时，不再受支持）。

> ⚠️ 下面克隆的是上游原版仓库（俄文界面）。如需中文界面，请改为克隆本汉化版仓库。

#### 安装与运行

```bash
pkg update && pkg upgrade -y
```
*（如果更新时询问 \[default=N\]，直接按 Enter 即可）*

```bash
pkg install git python clang make -y
```

```bash
git clone https://github.com/Runnin4ik/dpi-detector.git && cd dpi-detector
```

```bash
pip install -r requirements.txt
```

运行前请将手机切换为横屏模式！
```bash
python dpi_detector.py
```

### ⚙️ 自定义配置
你可以覆盖默认的文件和列表：

1. `domains.txt` — 用于检测可用性（HTTP、TLS 1.2、TLS 1.3）的域名列表。
2. `tcp16.json` — TCP 16–20KB 封锁测试的目标和端口。
3. `config.yml` — 配置参数（超时时间、DoH 服务器等）。
4. `whitelist_sni.txt` — 用于筛选可用域名的白名单 SNI 列表。

- **对于预编译包（.exe / Linux / macOS）：** 从仓库下载所需文件，放到可执行文件旁边的同一文件夹中，再进行修改。
- **对于 Docker：** 以挂载方式运行（可以挂载一个或多个文件）

<details>
<summary><b>各操作系统的挂载命令（点击展开）</b></summary>

```bash
# Bash (Linux / macOS)
docker run --rm -it --pull=always \
  -v $(pwd)/domains.txt:/app/domains.txt \
  -v $(pwd)/tcp16.json:/app/tcp16.json \
  -v $(pwd)/config.yml:/app/config.yml \
  -v $(pwd)/whitelist_sni.txt:/app/whitelist_sni.txt \
  ghcr.io/runnin4ik/dpi-detector:latest -t 123 -d discord.com
```

PowerShell (Windows)
```bash
docker run --rm -it --pull=always `
  -v ${PWD}/domains.txt:/app/domains.txt `
  -v ${PWD}/tcp16.json:/app/tcp16.json `
  -v ${PWD}/config.yml:/app/config.yml `
  -v ${PWD}/whitelist_sni.txt:/app/whitelist_sni.txt `
  ghcr.io/runnin4ik/dpi-detector:latest
```

CMD (Windows)
```bash
docker run --rm -it --pull=always ^
  -v %cd%/domains.txt:/app/domains.txt ^
  -v %cd%/tcp16.json:/app/tcp16.json ^
  -v %cd%/config.yml:/app/config.yml ^
  -v %cd%/whitelist_sni.txt:/app/whitelist_sni.txt ^
  ghcr.io/runnin4ik/dpi-detector:latest
```

带 Web 界面的 Docker：
```bash
docker run -d --name dpi-detector-web -p 7681:7681 \
  -v $(pwd)/config.yml:/app/config.yml \
  -v $(pwd)/domains.txt:/app/domains.txt \
  -v $(pwd)/whitelist_sni.txt:/app/whitelist_sni.txt \
  --restart unless-stopped \
  ghcr.io/runnin4ik/dpi-detector:web
```

或者在已下载的项目文件夹中通过 Docker Compose 运行：
```bash
docker compose up -d
```
</details>


### ⚙️ 带参数运行（CLI）

| 参数                  | 说明                                                    | 使用示例                     |
|:----------------------|:--------------------------------------------------------|:-----------------------------|
| `-t`, `--tests`       | 指定测试编号（不显示菜单）。                            | `-t 123` 或 `-t 4`           |
| `-p`, `--proxy`       | 使用代理（覆盖 `PROXY_URL`）。                          | `-p socks5://127.0.0.1:1080` |
| `-d`, `--domain`      | 检测指定的单个域名，忽略 `domains.txt`。                | `-d vk.com -d youtube.com`   |
| `-c`, `--concurrency` | 并发请求数量（覆盖 `MAX_CONCURRENT`）。                 | `-c 50`                      |
| `-o`, `--output`      | 自动将日志保存到指定文件。                              | `-o report_log.txt`          |
| `--batch`             | 关闭控制台中的所有提问和暂停。                          | `--batch`                    |

> **这些参数对预编译二进制文件同样有效**（`.exe` / Linux / macOS）— 它们接受与从源码运行 `python dpi_detector.py` 相同的标志。

### 运行示例

#### 从源码运行（Python）
```bash
python dpi_detector.py -t 0 --batch
```

#### 二进制文件（任意平台）
```bash
./dpi_detector_v4.2.4_linux_x86_64 -t 0 --batch
```

> **代理：** 设置 `PROXY_URL`/`-p` 后，所有测试的全部流量都会走代理，
> 包括测试 1 的 UDP 探测（通过 SOCKS5 UDP 中继；HTTP 代理无法中继 UDP，
> 此时 UDP 探测会直连）。要如实测量运营商的 DNS 篡改，请不要使用代理运行。

## 🤝 参与贡献
欢迎提交 Issue、Pull Request 和功能建议！

## 📜 许可证

[MIT License](LICENSE) — 可自由使用、修改和分发。

## ⚠️ 免责声明

本工具仅用于教育和诊断目的。作者不对使用本软件承担任何责任。

## 🙏 致谢

- 感谢 [hyperion-cs/dpi-checkers](https://github.com/hyperion-cs/dpi-checkers) 项目带来的灵感
- 感谢 **0ka** 的帮助与咨询

## 👀 相关项目
也推荐看看：
- [hyperion-cs/dpi-ch](https://github.com/hyperion-cs/dpi-checkers/tree/main/ru/dpi-ch) — _DPI comprehensive checker (go)_

## 💖 支持项目

### [通过银行卡或快速支付系统（SBP）](https://pay.cloudtips.ru/p/1421d4c7)

| 币种     | 网络   | 地址                                               |
|----------|--------|----------------------------------------------------|
| **USDT** | TRC20  | `TGtcb4JMT5F3KiEL16oZnj9ijB2Pag1jCX`               |
| **USDT** | ERC20  | `0x97413028546b5da4cbba4d9838c9d635a5333ab1`       |
| **USDT** | TON    | `UQApgV57_p0hQGBV9oxrDi7SvKqgN3pigw5YEA28VShrZ7X_` |
| **TON**  |        | `UQApgV57_p0hQGBV9oxrDi7SvKqgN3pigw5YEA28VShrZ7X_` |
| **BNB**  | BEP-20 | `0x97413028546b5da4cbba4d9838c9d635a5333ab1`       |
| **SOL**  |        | `9obMiD8hYfs4D8XskQjHPPtAKYPq9CaEZTbBMxtCjQ3k`     |
| **BTC**  |        | `bc1q7579xpmxcrz34lzmrxfupkpcczvemeqk2e9f4h`       |
| **ETH**  |        | `0x97413028546b5da4cbba4d9838c9d635a5333ab1`       |

## 🛠️ 自行编译汉化版

如果本仓库的 Releases 中暂无汉化版 EXE，可以在本仓库源码目录下使用 PyInstaller 自行编译（与上游的发布构建方式一致）。需要先安装 Python 3.8+。

**Windows（生成 EXE）：**
```powershell
python -m pip install --upgrade pip
pip install "httpx[socks,http2]" rich pyinstaller pyyaml certifi
python -m PyInstaller --onefile --console --clean --collect-all rich --collect-all httpx --collect-all certifi --collect-all yaml --add-data "domains.txt;." --add-data "tcp16.json;." --add-data "whitelist_sni.txt;." --add-data "config.yml;." --name dpi_detector_zh dpi_detector.py
```
编译产物位于 `dist\dpi_detector_zh.exe`。

**Linux / macOS：**
```bash
python -m pip install --upgrade pip
pip install "httpx[socks,http2]" rich pyinstaller pyyaml certifi
python -m PyInstaller --onefile --console --clean --collect-all rich --collect-all httpx --collect-all certifi --collect-all yaml --add-data "domains.txt:." --add-data "tcp16.json:." --add-data "whitelist_sni.txt:." --add-data "config.yml:." --name dpi_detector_zh dpi_detector.py
```
编译产物位于 `dist/dpi_detector_zh`。

**用 GitHub Actions 编译（fork 本仓库后）：**

1. fork 本仓库，把汉化源码覆盖到 fork 的 `main` 分支并推送（注意不要漏掉隐藏目录 `.github/workflows/`）。
2. 打开 fork 的 **Actions** 页，首次使用先点「I understand my workflows, go ahead and enable them」启用工作流。
3. 选择 **Release CI (Docker + Binaries)** → **Run workflow**，版本填如 `v4.2.4-zh`，运行。
4. 工作流会在 Windows 运行器上用 PyInstaller 编译 `dpi_detector_v4.2.4-zh_win10.exe`（Win10/11）和 `..._win7.exe`（Win7/8），同时编译 Linux/macOS 版，并自动创建同名 Release 把产物挂上去，到 fork 的 **Releases** 页下载即可。手动触发时 Docker 镜像两项会跳过（仅发布 Release 时构建），属正常现象。
5. 如需让程序横幅的更新检测指向你的汉化版仓库，把 `app/banner.py` 里的 `GITHUB_REPO = "Runnin4ik/dpi-detector"` 改成你的 `用户名/仓库名`；不改则检测的是上游原版的新版本。
