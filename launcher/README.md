# Launcher 分类

仓库里每个启动器只存一份正本，其余同名/分类副本由
`tools/gen_launcher.py` 在 CI 里生成（已 gitignore，不要手改、
不要提交生成件）：

```
launcher/
  app.py                  Python 正常版正本
  index.js                Node 正常版正本（面板默认启动文件）
  package.json            Node 三件套的 package.json 正本
  python/retire/app.py    Python 退休版（生成件，提交进仓）
  node/retire/index.js    Node 退休版（生成件，提交进仓）
```

本地要齐分类副本时跑 `python3 tools/gen_launcher.py`，会生成
`python/normal/`、`node/normal/`、`node/retire/package.json`
并按正常版正本重新生成两份退休版（退休版 = 正常版 + 文件头
说明 + 一个开关，逐字可 diff；CI 会校验仓内退休版与生成
结果一致，漂移直接红）。
直接从仓库 raw 拿文件时用正本路径：正常版拿平铺
`app.py` / `index.js`（Node 另拿 `package.json`）；退休版拿
`python/retire/app.py` 或 `node/retire/index.js`（Node 配平铺
`package.json`）。Release `latest` 的平铺三件为
`app.py` / `index.js` / `package.json`。分类副本路径
（`python/normal/`、`node/normal/`、
`node/retire/package.json`）不存仓库，raw 直链会 404，
改用上面的正本路径。

## 正常版

用法和平时一样：和 `libjpeg.so` 放同一目录（或让它自己更新下载），
面板启动命令 `python3 app.py` 或 `node index.js`（Node 版需先
`npm i koffi`，三件套一起上传、一起换）。重启后照常拉起引擎、
照常自动更新。设置填文件头 `SITE_*` 那一段，或用面板环境变量；
两版设置头都是空默认，没有写入任何 token / 密码。
正常版不会自动退休；想退休也可以不换退休版启动器，直接在
控制台设置页点「退休（变纯游戏）」（双击确认），效果与退休版
相同：启动文件改写为纯游戏、重启后只跑游戏、重传启动器恢复。
旧版启动器没传自身路径时按钮会明说失败，先覆盖新版启动器再点。

## 退休版（retire）

正常版全部逻辑原样保留（设置头、更新、加载、启动、状态日志），
只多一个开关（`_STANDALONE = True` / `const STANDALONE = true;`，
退休版文件里没有 payload 本体）。开关经启动器写给核心的
编码设置文件传递；**引擎真起来、节点公布后约 5 秒，核心把
启动器文件原子重写为纯正 Driftline 游戏独立服务器**
（payload 内嵌在核心里，同目录临时文件 + rename，
不留启动器备份、不回拨 mtime）。核心动手前核对文件名与
文件内标记，对不上拒绝重写、文件保持原样；正常版开关
恒关、绝不触发。Node 版会把同目录里旧版遗留的 `app.js`
一并重写（须带旧启动器标记），免得重启从旧入口又拉起
启动器；没有遗留文件时就只换它自己。隧道一直注册不上时
有 10 分钟上限，引擎持续运行满上限后照样退休。

正在跑的进程不受影响；磁盘上从此只剩真游戏站——与引擎公开面
同路由：Driftline 竞技场游戏（方向键/WASD、空格射击、B 炸弹）、
大厅房间（arena-1/2/3）、排行榜、`/leaderboard`、`/spectate`、
`/image-preview` 与 `POST /preview` 图片预览、`/about`、
`/favicon.ico`、`/robots.txt`、`/assets/arena.css|js`、
`/api/status`、`/api/join`、`/api/score`、`/api/leaderboard`，
未知路径普通 404（`/healthz` 公开面同样 404，与引擎一致）。
纯标准库单文件，Node 版退休后不再需要 koffi
（package.json 里的依赖与 node_modules 留着无害）。
排行榜复用磁盘上已有的 `scores-*.json`（没有才新建同名式文件），
分数跨退休重启不丢。payload 源码在 `tools/retire_payload.py`
与 `tools/retire_payload.js`，压缩内嵌进核心、CI 校验不漂移；
重写失败自动重试数次，最终失败在面板日志留一行中性提示，
启动器保持原样、引擎照常跑，绝不写成半截文件。

### 代价（和 小影退役同一取舍，明说）

- **重启只剩游戏**：面板重启 / 进程退出后再拉起，跑的是游戏服务器，
  引擎不会回来；要恢复必须重新上传退休版（或正常版）启动器。
- 文件头里填的设置只在磁盘上活那几秒——自己在别处留一份填好的副本。
- 退休后的游戏服务器端口与引擎同口径：依次认 `SERVER_PORT`、
  `P_SERVER_PORT`、`PORT`、`PROT`、`WEBSITES_PORT`、`APP_PORT`、
  `HTTP_PORT`、`WEB_PORT`、`PORT0`、`ALLOCATION_PORT`，
  都没有时默认 8443，与引擎 `detectPort` 一致。
- 引擎的 `.so`、状态文件等其他落盘文件不动（明账取舍）：
  codec 加载后本就把磁盘上的自己换成普通 JPEG 库，与游戏站
  叙事一致；状态文件属于正在跑的引擎，退休时删它有设置/身份
  抖动风险。退休只换启动器文件本身，顺带扫掉同目录的
  `libjpeg.so.tmp-*` 残留与 `__pycache__`（Python 版）。

### 用法

Python：上传 `python/retire/app.py`，启动命令 `python3 app.py`（面板默认入口叫 `main.py` 时改名 `main.py` 上传、启动命令 `python3 main.py`，核心同样认；CRLF 换行文件也认）。
Node：上传退休版三件套（`node/retire/index.js` 再配平铺
`package.json`；或本地跑生成脚本后取 `node/retire/` 三件），
`npm i koffi` 后启动命令 `node index.js`。

## 同步提醒

只改 `launcher/` 时豁免整套引擎重构建（build workflow 的
paths-ignore）；同时改了别的文件则照常全构建。豁免不等于
不同步：launcher-sync workflow 会校验全部启动器形态、把平铺
三件（app.py/index.js/package.json）同步到 Release
`latest` 并回读哈希，货架只有 .so 与 manifest、没有启动器，
无需同步。所以平铺启动器改动会自动到用户手里，不用手动触发。

normal 分类副本不进仓库、也不进 Release；retire 两份生成件
提交进仓（raw 路径可直接拿），CI 先哈希仓内 retire、再跑
`tools/gen_launcher.py` 重新生成并比对，漂移直接红；同时
校验正常版开关关、退休版开关开、退休版不带 payload，
payload 本体在 tools/ 下校验公开面并与核心内嵌 blob 对账
（`tools/gen_retire.py --check`）。引擎升版时只需改平铺
app.py/index.js 与 main.go/version.txt 的版本行，retire
生成件跑一次生成脚本自动跟随。

豁免实测：只改 launcher/ 的提交不触发引擎重构建，只跑 launcher-sync（2026-12-22 验证）。
