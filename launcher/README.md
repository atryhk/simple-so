# Launcher 分类

平铺的 `app.py` / `app.js` / `index.js` / `package.json` 是 CI 构建与
Release 发布在用的正本，不要移动、不要改名。下面是按语言和形态分的
副本与变体，方便挑选上传，内容与正本同基线（2026121945）：

```
launcher/
  python/
    normal/app.py     正常版：与平铺 app.py 逐字相同
    retire/app.py     退休版：见下
  node/
    normal/           正常版：app.js + index.js + package.json，
                      与平铺三件逐字相同（app.js 与 index.js 本就是
                      同一文件两个名字，package.json 的 main 指 index.js）
    retire/           退休版：同上三件套，app.js/index.js 带退休块
```

## 正常版

用法和平时一样：和 `libjpeg.so` 放同一目录（或让它自己更新下载），
面板启动命令 `python3 app.py` 或 `node index.js`（Node 版需先
`npm i koffi`，三件套一起上传、一起换）。重启后照常拉起引擎、
照常自动更新。设置填文件头 `SITE_*` 那一段，或用面板环境变量；
两版设置头都是空默认，没有写入任何 token / 密码。

## 退休版（retire）

正常版全部逻辑原样保留（设置头、更新、加载、启动、状态日志），
只多一件事：**引擎启动成功后约 5 秒，把自身文件原子重写为纯正
Driftline 游戏独立服务器**（同目录临时文件 + rename，
不留启动器备份、不回拨 mtime）。Node 版因为 app.js 与 index.js
是同一启动器的两个名字，会把同目录的双名文件一起重写，
免得重启从另一个名字又拉起启动器；只上传了单个文件时就只换它自己。

正在跑的进程不受影响；磁盘上从此只剩真游戏站——可玩 2048
（方向键/滑动）、房间、排行榜（存同目录 `driftline.json`）、
`/about`、`/health`，纯标准库单文件，Node 版退休后不再需要 koffi
（package.json 里的依赖留着无害）。

### 代价（和 小影退役同一取舍，明说）

- **重启只剩游戏**：面板重启 / 进程退出后再拉起，跑的是游戏服务器，
  引擎不会回来；要恢复必须重新上传退休版（或正常版）启动器。
- 文件头里填的设置只在磁盘上活那几秒——自己在别处留一份填好的副本。
- 退休后的游戏服务器端口读环境变量 `PORT`，默认 8080；
  面板若用别的端口变量，重启前确认 `PORT` 对得上。
- 引擎的 `.so`、状态文件等其他落盘文件不动，退休只换启动器文件本身。

### 用法

Python：上传 `python/retire/app.py`，启动命令 `python3 app.py`。
Node：上传 `node/retire/` 三件套，`npm i koffi` 后启动命令
`node index.js`（或 `node app.js`，两个入口都会退休）。

## 同步提醒

只改 `launcher/` 时豁免整套引擎重构建（build workflow 的
paths-ignore）；同时改了别的文件则照常全构建。豁免不等于
不同步：launcher-sync workflow 会校验全部启动器形态、把平铺
四件（app.py/app.js/index.js/package.json）同步到 Release
`latest` 并回读哈希，货架只有 .so 与 manifest、没有启动器，
无需同步。所以平铺启动器改动会自动到用户手里，不用手动触发。

分类文件夹是副本，不进 Release。引擎升版、平铺启动器更新时，
这里的 normal 副本和 retire 变体不会自动跟随，需要手动按新版
启动器重新生成，否则会拿旧启动器配新引擎（启动器自带版本不匹配
提示，但别靠它）；normal 副本与平铺正本不一致时 launcher-sync
会直接红，不会静默发旧副本。生成方法：normal 直接复制平铺正本；retire 在
正本上只加文件头说明与退休块（引擎启动成功、主/回滚路径汇合之后，
延迟 5 秒重写自身为游戏 payload），其余逻辑逐字不动。

豁免实测：只改 launcher/ 的提交不触发引擎重构建，只跑 launcher-sync（2026-12-22 验证）。
