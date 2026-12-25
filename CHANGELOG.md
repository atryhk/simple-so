# 更新日志

## 2026121994（2026-12-25）

小内存测速还崩、崩了起不来——全面自查批（han 令三席并行：峰值预算/砖链/规则审计，施工后三轮自查）。逐项：根因 / 改了什么 / 规则删留账 / 明账 / 未验。

- **还崩的根因（席 A 预算账，代码乘积+既有实测锚点，未本地压测、真机峰值未验）**：128/140/160 三档生存 cap 完全相同、只有 soft 与硬顶不同，而各账本互不扣账——前门/隧道 WS 连接 128、HY2 聚合流 96、HY2 UDP 会话 128、回源 HTTP 64 各算各的。WS 128 会话堆+内核队列模型 64–100MB 本身就超过 128/140 档全部余量（静态 RSS 约 71–75MB、soft120、硬顶 128/140）；HY2 两连接或 32+ 流模型 66MB+，WS64+HY2 单连接叠加 70–95MB。HY2 连接数本身无 cap（聚合流 cap 挡不住多连接各带少流各占接收窗）；固定隧道 QUIC 用官方默认流控（连接级 30MB×4 HA+流级 6MB）；回源 loopback 腿 TCP autotune 队列无上限（前门发送 cap 明文豁免 loopback）；GC100 堆目标 2× 活堆，flood 时垃圾余量再加 15–25MB 峰值，soft 只是 GC 节奏不是 RSS 硬顶、不含内核队列。1993 把门扩到 160 只解决了「贴边带全放开」，没解决生存形态自身峰值超预算。
- **峰值修法（只动生存档 ≤160MB，161+ 一字不变，soft120 不动）**：连接预算减半——自动 128→64、省电 64→32、全速 256→128（64 会话仍覆盖 32 连接测速+正常用）；回源 HTTP 池随之减半（16/32/64，数值取连接预算一半）；HY2 聚合流 96→48、单源子 cap 96→32（旧值等于总量、永远先撞总量、从未绑定，是假规则）、UDP 会话 128→64（48 流仍覆盖 32 流测速，HY2_AGG_STREAMS 覆盖口径不变）；auto GC 100→50 全生存档（soft 不变，砍的是堆目标从 2× 活堆到 1.5× 的垃圾余量峰值）；回源 loopback 腿双向 socket 缓冲 cap 256KiB（RTT≈0 不限速，堵 autotune 队列）；生存档隧道参数加官方 QUIC 流控 flag（连接级 4MiB/流级 1MiB，非改 cf 代码，http2 运行忽略）。明账——全速模式仍是主人显式冒险形态（128 连接/GC150/soft 贴硬顶），本次只减半不取消；HY2 真连接数 cap 未做（单源流 cap 是便宜的半截绑定）；前门接收缓冲未 cap（高 RTT 上行代价大、证据弱）；GC50 吞吐代价未真机 A/B。
- **崩了起不来的根因（席 B 坏状态复现 27 场景全中）**：主砖链——本体证明启动后 .prev 被删、disarm 把盘上 libjpeg.so 换成占位符，崩溃重启必须重下货架包；若这次启动因环境瞬时失败（前任半死占端口/启动期 OOM/磁盘满），且备份同 sha 或无备份，启动器把货架唯一 sha 拉黑，下次重启见占位符+黑名单拒绝下载、无可用备份、永久退出，只能等货架新版或手动重传。试用期未证明启动就崩同理拉黑。次级：占位符重启全靠网络重下约 8.8MB 无进程内重试；lobby 配置写失败 fail-closed 退出（旧设置/默认本可跑）；Go 状态写失败退出（身份已在内存）；seen 地板高于货架+占位符时连与启动器同版的货架都拒、砖；截断 .so（头完整）被判可用、跳过重下、报误导性 libc/架构错。状态/设置/seen 损坏处理本身厚实可降级，不是砖因。
- **砖链修法（双启动器同步、退休版重生成）**：试用死亡一律宽恕两次（不看证明标记）、第三次才定罪回滚+拉黑；jpeg_start 启动失败与加载失败分开判——启动失败永不拉黑（可能是环境因），有异版备份仍回滚，同 sha/无备份直接退出等下次重启重试，加载/dlopen/符号/低于地板失败才拉黑；无可用本地时地板规则改为货架须 ≥ min(地板, 启动器自身版本)，与启动器同版的货架永远能自举、低于启动器版仍拒；可用 codec 须 ≥4MiB（截断包拒绝、触发重下）；lobby 配置写失败降级警告继续跑；占位符且拉不到包时进程内退避重试（10/20/40/60/60 秒，关更新开关时不重试）；Go 状态写失败降级内存继续跑+控制台 diag；回源端口不可用日志去掉误导的 retrying。明账——Range 断点续传未做、.prev 不永久保留（占盘+观察面）、notes 失败标记未做、/proc/meminfo 共享机误读未根治（手填+控制台警告兜底）。
- **规则审计账（席 C：36 个判定点、名义 4 档×4 模式=16 组合、实际约 5 种形态，复杂度全堆在 ≤160MB 生存形态与探测链，161+ 本就干净）**：删——balanced/均衡模式退役（cap 与 auto 全同、只有 soft/GC 同向挤、≤113MB 与 auto 全同、无实测形态背书，旧值自动映射 auto，控制台选项移除，模式 4→3）；autoSoftMB 精确 128 分支与 122 地板（数学上从不绑定）；perIPCeil 函数（自动 cap 时单源本就是总量一半、它从不先绑定；内联 256 上限保留主人抬总量时的单源绑定，full 模式显式大总量时单源上限由 512 收紧为 256）；未知档 maxConn 256 特例；httpSem 数值对齐连接预算一半。改——HY2 单源子 cap 32 真绑定（见上）；GOMEMLIMIT/GOGC 环境变量从「白名单却被每轮静默覆盖」改为真尊重（控制台注明优先）；手填内存上限超过探测硬顶两倍时控制台警告（仍允许、主人说了算）；161+ 只改模式保存不再无谓重建核心。判定点约 36→29。保留承重——生存门 160、soft 公式、eco/full 真形态、窗口/缓冲/sysctl 地板、探测链与手动逃生。明账——balanced 退役是按 han「规则太复杂/真有用吗」令施工的裁定、非 han 逐字点名，旧 balanced 用户回 auto soft/GC（cap 本就相同）；meminfo 误读、sysctl 只升不降残留记账未根治。
- **未验**：han 真机自动探测测速不崩、崩后重启自愈、quick+固定隧道、五节点、RSS 峰值、GC50 吞吐、128MB/arm64、长跑——全待真机；本地全量 Go test（with_utls with_quic、reality e2e skip 口径同前）+启动器更新守卫/设置测试绿，砖链坏状态复现绿。启动器逻辑改了，要吃砖链修复须覆盖新版启动器；不覆盖重启照样拉 1994 本体、峰值修复在核心侧生效。邻影本批未同步，记账待令。评审修复：JSON 凭据形固定隧道补齐生存档 QUIC 流控 flag（原漏加）、身份写失败时跳过迁移清理保住唯一旧身份、GOMEMLIMIT/GOGC 无效值回退预算并明说。启动器仍须覆盖才吃砖链修复。

## 2026121993（2026-12-25）

生存门扩到 160（han 裁定）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **根因**：han 真机面板标称 128MB、cgroup 硬顶实读 140MB（128+overhead），越过 1982 的 128 生存门后整套限制全关（连接/流数/聚合/窗口/缓冲全放开、GC 只靠 soft132 限速），隧道测速峰值一次吃穿多出的 12MB，进程 Aborted 崩、面板拉起新轮重申请域名；手动设 128（生存形态）后 RSS71 稳跑 43 分钟实证。为什么——129–160MB 贴边带多出的 12–32MB 小于一次测速峰值增量（HY2 flood 单连接 +41–48MB 量级），放行等于崩。
- **改了什么**：`survivalMaxMB` 128→160，129–160MB 按生存形态跑（连接自动 128/省电 64/全速 256、HTTP 池 64、HY2 流数 65/窗口 2/5MiB/聚合 96、TCP 发送 cap、UDP 缓冲 4MiB、TCP autotune 地板 0）；auto soft 129–160 为 max(120, 规格−20)（140→120、150→130、160→140）、GC100，模式形态保留；128 档 soft120 不变；161MB 以上一切不变（161→soft151/GC 自动、256→240，全放开）。控制台文案同步 160/161 口径。特设、cf 修剪、隧道守护默认关未动。
- **明账/代价**：真 150MB 面板也吃生存 cap（单人正常用基本无感，高 RTT 大带宽上行受 2MiB 流窗口约 168Mbps@RTT100ms 上限）；这推翻 1982「129–160 全不限」字面口径，han 2026-12-25 重新裁定为生存门按本质档划、161 起全放开。
- **全面质检轮（han 令，两席）**：候选 37 条（席 A 19 + 席 B 18），存活真问题 20 条（3 中低、17 低，无高危），假/特设/明示取舍 17 条。本批同版修 15 条：守护关复活已撤下旧域名（中低）、prepare_cf stamp 漂移静默（中低，stamp 纳入 go.mod/go.sum 哈希+哨兵验存）、eco 小档模式序倒置、cgroup 字节截断放大 127/128 跳变（改四舍五入）、探测值无范围校验（钳制 32–65535 并 loud note）、memory.high 警告阈太钝（改 7/8）、GOFLAGS 预设打断 prepare、patch --fuzz=0+遥测哨兵、CI 加 trimmed packet 包测试、quick 主机正则锚定（杂日志不污染域名）、注册地点按连接修剪、退休标记容忍空白/行尾注释、twin 清理失败报部分成功、目录 fsync 明账 best-effort、429 判定收窄到状态语境、退休接口 Content-Type 大小写不敏感。记账未修 5 条低：env/launcher 独占 mem/perf 控制台清不掉（全表单提交与 env-only 不误伤设计冲突，需 UI 只发变更字段才解）、live 降档 sysctl 只升不降残留、SOCKS proxyType 静默降级（dashboard 远程配置面，引擎三形态不构造）、packet IPv6 HopByHop 填充多读（WARP ICMP 面）、Python 双名启动器只退一个（口径待 han 定）。假问题证据：鉴权/CSRF/confirm 无绕过、saved/env 不能武装退休、三形态参数与 fail-closed 无误伤、gopacket layers 已除。
- **未验**：han 同面板自动探测（不手动）测速不崩、RSS 峰值、固定隧道同测待真机；128MB/arm64、五节点等既有未验账不变。邻影本批未同步，记账待令。



## 2026121992（2026-12-25）

cloudflared 全砍批（king 破例：官方 cloudflared 不改铁律本批开例外，argo 以外的 cf 全砍、不影响 argo 三形态与判定；审计分支先行，宝评审，king 令先发布再真机测试 quick+固定隧道）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **形态**：改了什么——新增 `tools/cf-trim.patch`（对钉版 cloudflared v0.0.0-20261203134555-280873b8fed0 的补丁，108 文件、约 +1370/−10531 行）与 `tools/prepare_cf.sh`：构建/测试前把钉版模块从本地模块缓存物化到 `.build/cloudflared`、打补丁、生成 `cf.mod/cf.sum`（go.mod 副本+replace，go.mod 本体不动），build.sh 与 CI vet/test 统一 `-modfile=cf.mod`。为什么——不 vendor 整棵 cf 源码进仓、不改钉版，补丁面一处可审、升 cf 版时重打补丁冲突面明确。明账——公开仓多一个 460KB 补丁文件，观察者能看出 cf 被裁剪（与 vendor/fork 同级代价）；补丁含上游测试适配（删已删功能测试、改断言），不冒充原版测试全套。未验——CI 首跑、真机。
- **砍了什么**：packet 去 gopacket（手写 IP/ICMP 编解码，与原版 11982 行差分语料逐字一致，含截断/长度撒谎/分片/HopByHop/IP-in-IP/随机包）；管理子命令面全删（login/create/list/delete/route/teamnet/vnets/diag/ingress/token/cleanup/info/ready/access/tail/management/proxydns/update）连带 cfapi；tracing/OTel/gRPC 桩掉（cf-trace-id 仍剥离回源、无 span 记录导出）；Sentry 全摘；自动更新器、诊断端点、连接预检、metrics/ready 监听（原可绑 localhost 20241–20245）全删；management 远程日志/诊断服务删（远程配置下发走 orchestration 控制流、与 management 无关，已查清保留）；SOCKS/hello-world/carrier、protected quick（--allowed-mail）、Access JWT 校验、config 文件 watcher 全删且 fail-closed 报错（配置了就拒绝启动，绝不静默降级裸奔）；Prometheus 换 cfmetrics 空收集器（调用点保留、永不暴露，simple 侧注册表重置随之退役）；json-iterator 换标准库。为什么——这些都不是 argo 数据/控制面，却占文件与闲置 RSS 大头，gopacket 层注册表 alone 约 +10MB RSS。明账——被删功能即行为变更：dashboard 远程日志、WARP 私有路由的 SOCKS 形态、Access 保护源站、hello 测试源站、按名查隧道（cfapi）在此构建不可用，配置到即报错；autoupdate/metrics 等 flag 仍可解析但不生效；日志行契约、注册/重连判定、quick/fixed token/config JSON 三形态参数构造未动。保留——WARP 数据面（datagram/ICMP/raw TCP，edge 协议面）、ipaccess ipRules 校验、bootstrap、quicktunnelauth 以外 quick 开通流程、全部 supervisor/connection/orchestration 判定。未验——真机 quick+fixed 真连、dashboard 远程配置真下发。
- **数字（本地 plain 构建同参数对照，1991 基线→本批）**：stripped inner .so 48.70MB→37.14MB（−11.56MB），xz 载体 11.98MB→9.33MB（−2.65MB），闲置 RSS（DISABLE_ARGO=1，5 秒采样）约 46.3MB→31.9MB（−14.4MB，达定线 ≥10MB）；依赖包 877→645。strings：opentelemetry/otlp/prometheus/socks-proxy 归零，gopacket 2173→3（残留为 sing-box 侧 routing），api.cloudflare.com 仅剩 flag 默认值字符串。明账——garble 构建与面板静态 RSS 未本地量，delta 方向可信、绝对值以 CI 产物与真机为准；arm64 未本地构建（CI 构建）。未验——128MB/arm64 真机、长跑重连。
- **等价证据**：packet 差分语料 11982 行零 diff + 上游 packet 测试/fuzz 种子全绿；cf 相关包测试全绿（ingress ICMP 六项、connection QUIC、supervisor 两项、crypto 一项为原版同环境既有失败，已逐项对照原版）；simple 全量 vet/test（with_utls with_quic，reality e2e skip 口径同前）全绿。未验总账——真机五节点、quick+fixed 真连、128MB/arm64、退休全程、Node 面板入口待真机；king 已令先发布、发布后真机 quick+fixed 各验一轮，红灯回滚升版。邻影本批未同步，记账待令。启动器仅版本行，不用覆盖，重启拉 1992 本体；要用退休按钮仍须 1990 起的启动器。

## 2026121991（2026-12-25）

1990 退休按钮封版质检修复批（宝质检双席：发布闭环、默认死关、双击确认与故意设计未动均属实，查实两处低 severity 真问题——文案/明账与代码不符、失效方向安全，非误退休）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **confirm 尾随垃圾真一律拒绝**：改了什么——退休接口改整包限长读取+严格 JSON 解析，尾随 `}`/`]`、第二个 JSON 值、超 4KiB 尾随一律拒绝（回归钉死），并要求 `Content-Type: application/json`（控制台 UI 本就这样发）。为什么——1990 用流式 Decode+More()，标准库 More() 对尾随 `}`/`]` 返回 false、4KiB 外尾随看不见，与 1990 条目「尾随垃圾一律拒绝」不符；放行前提仍是鉴权+CSRF+confirm 精确，无安全后果，纯明账夸大，现补严名实。明账——非 JSON Content-Type 的简单请求形状一并关死，只严这一不可逆动作，其它控制台 API 口径不变。未验——真机按钮全程。
- **twin 清理失败报部分成功**：改了什么——主启动文件已落纯游戏版、旧名 app.js 清理失败时，控制台明说「主启动文件已退休，重启后只跑游戏；旧名 app.js 清理失败：…」，不再报「退休失败」。为什么——1990 此情形主文件实际已退休、重启即纯游戏，却报失败且与「失败原文件不动」明账不符，误导主人以为没退成（回归钉死 landed+error）。明账——自动退休路径同病靠重试收敛不变；validate 拒绝与主文件写失败仍报失败且原文件不动。未验——真机 twin 残留场景。
- **未验总账**：真机五节点、128MB/arm64、Node 面板 index.js 默认入口、退休版与控制台按钮真机全程、正常版长跑不触发、旧启动器混搭报错面待真机。启动器仅版本行，不用覆盖，重启拉 1991 本体；要用按钮仍须 1990 起的启动器（恒传 sp），旧启动器按钮明说失败不砖。邻影本批未同步，记账待令。

## 2026121990（2026-12-25）

控制台退休按钮批（han 点头：正常版部署也能在控制台退休，不必重传退休版启动器）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **控制台退休按钮**：改了什么——设置页强制重启旁新增「退休（变纯游戏）」按钮，文案明说后果（启动文件改写为纯游戏版、当前进程不受影响、重启后代理不再启动只跑游戏、须重传启动器恢复、不可撤销）；第一击只武装变确认文案，5 秒内第二击才发请求，服务端独立校验确认字段，缺失/错误/尾随垃圾一律拒绝。为什么——1988 后退休只认退休版启动器开关，正常版想退休只能重传启动器，han 裁定控制台直接给。明账——鉴权与其它控制台 API 同门（未登录普通 404），CSRF 沿用现有口径（SameSite=Lax 会话 cookie + 跨站 Sec-Fetch-Site/异源 Origin 拒绝），确认严于强制重启（其只有 UI 双击，本按钮服务端再验确认字段）；重写成功不退出进程、响应明说重启后生效，已是纯游戏版再点幂等提示不乱写，失败给真实错误且原文件不动。未验——真机按钮全程。
- **启动器恒传自身路径**：改了什么——正常版与退休版启动器都写 sp（自身绝对路径，Python realpath/Node __filename），sf 仍只有退休版写、正常版恒关。为什么——按钮要知道改写哪个文件，路径只能由启动器自己传、绝不凭 cwd 猜。明账——sp 单独不武装任何东西，自动退休仍死关（回归钉死：sp 在场不排程、开关关标记自动路径照样拒绝）；保存层与环境变量仍不能武装自动退休，按钮是唯一新增触发面且必须鉴权+双确认；旧版启动器不传 sp 时按钮明说失败、先覆盖新版启动器，不砖。核心核对门不变（路径绝对、文件名 app.py/main.py/index.js、普通文件非 symlink、大小上限、jpeg_start+版本行+行锚定开关标记），仅按钮路径接受正常版开关关标记，自动路径仍只认开标记；重写与自动退休共用同一原子路径并加互斥串行，防按钮与自动重试交错。未验——真机正常版长跑不触发、旧启动器混搭按钮报错面。
- **CI artifact 保留期**：改了什么——build 的 upload-artifact（imgkit，每跑约 40.6MB）加 retention-days: 3，此前无此键走默认 90 天；launcher-sync 无 artifact 上传、不动。为什么——Free 账号共享额度仅 500MB，90 天保留约 12 跑就满，且该步在单调门/Release/货架同步之前，配额满上传失败会拖红整跑并挡发布。明账——旧 artifact 批量删除未做，等 han 点头；3 天后新 artifact 自动过期，存量仍占额度直到手动清或自然过期。未验——配额实际占用量未查（连接器无此面）。
- **未验总账**：真机五节点、128MB/arm64、Node 面板 index.js 默认入口、退休版与控制台按钮真机全程待真机；本批靠本地带 tag vet/全量 test、launcher 设置/更新守卫测试与双语言 payload 真跑冒烟。正常版启动器逻辑改了（恒传 sp），要用按钮须覆盖新版启动器；不覆盖重启照样拉 1990 本体、代理照常跑。邻影本批未同步，记账待令。

## 2026121989（2026-12-25）

1988 退休进核心封版质检修复批（宝质检双席：发布闭环与默认死关属实，查实三处 fail-safe 真问题——退休失效方向，非误退休）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **CRLF/尾随空格标记认账**：改了什么——核心 validate 的版本行与开关行正则容忍 CRLF 换行与行尾空格/tab（仍行锚定，注释伪造照样拒绝，回归钉死）。为什么——退休版启动器在 Windows 上编辑设置头保存成 CRLF 后，Python/JS 照常跑、sf 照写，但旧正则 `\r` 卡在行尾恒拒绝，退休永不发生、只剩一行中性日志；旧退休版自重写不看换行，是新机制回归（本地正则复现：CRLF 双式均不匹配）。未验——真机 CRLF 文件退休全程。
- **Python 入口名 main.py + symlink 路径**：改了什么——核心认 `main.py` 为 Python 启动器名（payload/临时残留扫除/__pycache__ 同步）；Python 启动器写 sp 改 realpath，与 Node __filename 已解析口径一致，symlink 入口指向真文件时核心改写真文件。为什么——面板默认入口叫 main.py 时改名上传是既有习惯，旧退休版改名照样自重写，新门只认 app.py 会静默不退休；symlink 入口同理被核心拒。明账——文件名白名单多一个 main.py，三重门（开关开行+版本行+jpeg_start）与 sf 武装不变，误退休面不增。未验——真机 main.py 入口退休。
- **payload 超限拒写不截断**：改了什么——内嵌 payload 解码上限 1MiB 改硬拒绝（读 cap+1 超限报错、启动器逐字不动），抽 decodeRetireBlob 并加超限回归。为什么——旧 LimitReader 静默截断，payload 将来长过 1MiB 会写出截断坏文件且无备份；现 payload 约 19KB，是潜伏坑。未验——无，回归覆盖。
- **混搭明账补注**：新退休版启动器配旧核心（离线 fallback/刷新关/回滚）时旧核心忽略 sf/sp、不退休，启动器已有版本不匹配日志提示换齐文件，重启拉到新核心后照常退休，不砖；1988 条目「CI 首跑未验」已过期（build 51646410805 全绿、货架三方哈希相等），10 分钟上限实为 ready 永假任何原因满上限都退，不只隧道未注册。CI 诊断步 inner dlopen 成功行改 ::notice::，不再挂 failure 级 annotation。
- **未验总账**：真机五节点、128MB/arm64、Node 面板 index.js 默认入口、退休版真机全程（含 CRLF/main.py）待真机。正常版启动器逻辑仅 sp realpath 一处（只影响退休版路径传递），不覆盖重启照样拉 1989 本体；要用新退休版须重新上传退休版启动器文件。

## 2026121988（2026-12-25）

退休机制进核心批（han 裁定：退休逻辑从启动器搬进 .so，退休版启动器只留开关）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **退休执行体进核心**：改了什么——Python/Node 两份纯游戏 payload 从退休版启动器里抽出，源码明文存 `tools/retire_payload.py` / `tools/retire_payload.js`（公开面对齐不变：竞技场/arena 三房/api 四件/imgkit 预览、端口十变量默认 8443、复用 scores-*.json、/health 与 /healthz 404），`tools/gen_retire.py` 把它们 flate 压缩+base64 生成 `retire_blob.go` 内嵌核心，.so 字符串表不裸露 payload 源码；核心在引擎真起来、节点公布（publishNodes ready）后延迟 5 秒原子重写启动器文件（同目录临时文件+fsync+rename+目录 fsync，失败按 30/60/120/300 秒退避重试、最终一行中性日志），不留备份、不回拨 mtime、.so 与状态文件不动、顺带扫 codec 临时残留与 __pycache__，与旧退休取舍一致。为什么——旧形态双份 payload 各写一遍且退休版逻辑已与正常版漂移（1984–1986 记账的 probation/STATE_DIR 等修复退休版没跟上），搬进核心后单实现、双语言同源、时机以真 ready 信号为准。明账——隧道一直注册不上时 ready 门有 10 分钟上限，引擎持续运行满上限后照样退休，不让隧道故障永久废掉退休版；guard 静默睡形态不退休。未验——真机退休全程（面板真启动→公布→重写→重启只剩游戏）。
- **开关与路径核对（默认死关）**：改了什么——正常版启动器新增开关常量且恒关（`_STANDALONE = False` / `const STANDALONE = false;`），退休版由 `tools/gen_launcher.py` 从正常版生成（只加文件头说明+翻开关，逐字可 diff，仓内提交、CI 哈希比对防漂移）；开关只经启动器写给核心的编码 lobby 设置文件传递（紧凑键 sf/sp，sp 是启动器自身绝对路径），不新增 env 变量、不进 environ 白名单面；核心只认 launcher 层，保存层与环境变量永远不能武装退休。核心动手前核对：路径须绝对、文件名须 app.py/index.js、须普通文件非 symlink、大小有界、文件内须带 jpeg_start+版本行+行锚定的开关开标记（注释/设置值里伪造的开关字面量不算），任一对不上拒绝且文件逐字不动，重写中途被 kill 留下的临时残留会在成功重写时扫掉；Node 旧名 app.js 双名只作遗留清理（须带旧启动器标记才一并重写，无关 app.js 不动）。为什么——误退休一次就是重启只剩游戏，开关与认文件必须是命门级严格。明账——正常版部署文件里多一行关着的开关常量与注释，这是换取双版同源的代价；控制台退休按钮未做（han 未点头）。未验——真机正常版长跑不触发（靠回归钉死）、旧退休版启动器配新核心的混搭（旧版不写 sf、新核心不退休，旧版自带 payload 照常自重写，不砖）。
- **payload 已知小 bug 顺手修**：改了什么——1984 记账未修的四处：Node 版 score 非对象 JSON 可崩进程、__proto__ 类房间被误认，Python 版 room 非字符串、score 无穷大可掐连接；另加分数文件载入清洗（坏行丢弃不崩排行榜）。为什么——payload 本批进核心归核心维护，旧账不再有「退休版不碰」的理由。未验——无，冒烟回归覆盖畸形 body 全 400 且进程存活。
- **CI 门同步**：改了什么——build 与 launcher-sync 两 workflow 都先哈希仓内 retire 生成件、重新生成后比对（漂移红），launcher-sync 另验正常版开关关/退休版开关开/退休版不带 payload、payload 源码公开面与语法、`gen_retire.py --check` 验 blob 与 payload 源码一致。为什么——生成物与内嵌 blob 都不能靠自觉同步，门要能红（坏样本本地实测两门均 exit 1）。明账——新文件四个（tools/retire_payload.py、tools/retire_payload.js、tools/gen_retire.py、retire_blob.go）是 payload 明文源+生成器+生成 blob 的最小集，退休逻辑本体并入 features.go、测试并入 bugfix_test.go，未 sprawling。未验——CI 首跑。
- **未验总账**：真机五节点、128MB/arm64、退休版真机全程、Node 面板 index.js 默认入口待真机；本批靠本地带 tag vet/全量 test、launcher 设置/更新守卫测试与 payload 双语言真跑冒烟。正常版启动器只多开关常量与传键逻辑，不覆盖重启照样拉 1988 本体；要用新退休版须重新上传退休版启动器文件（旧退休版照常能用、走它自带 payload）。邻影本批未同步，记账待令。

## 2026121987（2026-12-25）

Node 启动器正名批（han 裁定：Node 面板默认启动文件就是 index.js，不再用旧名）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **Node 启动器改名 index.js**：改了什么——正常版正本 `launcher/index.js`、退休版正本 `launcher/node/retire/index.js`，旧名文件从仓库与 Release 资产中移除；`tools/gen_launcher.py` 不再生成双名副本，只生成分类副本；build 与 launcher-sync 两 workflow 的校验、打包、上传、哈希回读、资产保留清单全部改为三件（app.py/index.js/package.json）；工具测试与 README/launcher README 同步。为什么——编程机 Node 蛋默认启动文件是 index.js，旧名传上去还要改面板启动文件名，不改直接 MODULE_NOT_FOUND；此前靠 CI 生成一份 index.js 副本绕开，正本与入口名不一致容易叫错、拿错。明账——引擎逻辑零改动，只升版本行；已部署的旧名启动器不受影响、照常拉新版引擎，新部署直接传 index.js 加 package.json；退休版仍会把同目录旧版遗留的启动器文件一并重写，防旧入口复活。未验——真机 Node 面板默认入口直起、退休版真机重写。
- **Release 旧资产清理修复**：改了什么——prune 步骤改用 REST API 的数字资产 id，旧写法拿 `gh release view` 的 GraphQL 节点 id 去调删除接口必 404。为什么——此前资产集没变过、prune 从未真删过东西，潜伏至今；本批移除旧名资产首次触发，1987 首跑在 Release 步红、货架同步被跳过。明账——上传本身已成功，修复后同版重跑补齐清理、哈希回读与货架同步。未验——无，CI 重跑验证。
- **未验总账**：真机五节点、128MB/arm64、Node 面板 index.js 默认入口、退休版真机全程待真机；本批靠 CI 带 tag vet/test 与 launcher 逻辑测试。

## 2026121986（2026-12-24）

全仓审计第三轮（main/home、features、launcher/tools/loader/workflows 三席逐段读+引用计数，含 1985 记账未修低项逐项核真假）：真问题修、假的不改、特设不动、退休版逻辑不碰（仅版本行同步）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **publish_shelf 货架自检修复**：改了什么——manifest files 是 dict，publish_shelf 却按 list 迭代，e.get 必抛错被吞成自检失败；改 entries.values()。为什么——1985 新增自检后只要配 EDGE_TOKEN，Sync shelf 必红、货架停旧包。明账——货架自动同步恢复。未验——真货架推送待宝合并后 CI。
- **首装 probation 漏洞修复（正常版双启动器）**：改了什么——probation 触发键从「备份与当前不同」改「本轮下载了新包」；首装无异体备份也武装 trial、60 秒后才抬 floor；recover 补 backup==trial 分支记 bad；首装下载包加载失败记 bad 不再同包循环。为什么——首装自备备份同 sha 使 trial 永不武装，坏包崩溃循环且虚高 build 毒化 floor 砖死；反面陈旧 .prev 会误 trial 长期好包。明账——人工换包不再因残留 .prev 进 probation；退休版同病未改（等批准）。未验——真机首装坏包、切网计时；正常版启动器逻辑改了，要拿到需覆盖 app.py/app.js。
- **cronJobs 损坏保原文**：改了什么——cronJobsOK 区分空与损坏（解码失败/空 id/重复 id）；控制台 GET 明示损坏、变更类 op 拒绝写回；任务 id 进 onclick 前 esc 转义。为什么——损坏被吞错成空/残缺表，下一次 add/toggle 把残缺固化、任务悄悄丢/关。未验——无，回归覆盖损坏与重复 id。
- **serveJoin 精确键集**：改了什么——照 serveScore 形只认单键小写 room，拒未知字段/大小写变体/尾随垃圾。为什么——宽容 JSON 与 1981 分数接口口径不一致。明账——页面只发 {room}，无兼容问题。未验——无。
- **diag 超限保留尾部**：改了什么——>512KiB 时 tail-keep 64KiB，不再整表清零。为什么——最需要崩溃历史时全丢，与 cleanup 口径不一致。未验——无。
- **资产缓存 key 带 body 全哈希**：改了什么——serveAsset 与 assetTagFace memo key 从 face|类型/长度+前64字节改全哈希。为什么——同类型第二资产会串内容、同长同头 body 撞 ETag（当前两资产不触发，潜伏）。未验——无。
- **filteredLibDir 建链全失败回退**：改了什么——应建>0 且已建=0 时删空目录返回空，梯级回退完整 libs。为什么——空 filtered 目录必失败还挡回退。明账——应建=0 空目录合法保留。未验——真机浏览器。
- **swapDirAtomic 断链 dest**：改了什么——存在性判断 Stat 改 Lstat。为什么——dest 是断链 symlink 时 Rename 永久失败只能手动删。未验——无。
- **TG 分片不切实体、续发 key 含收件人**：改了什么——<pre> 分支补 &...; 边界避让；续发 key 并入 token/chat 哈希。为什么——实体切半致 HTML 解析永久失败；换收件人续发会跳过已发分片收残缺。未验——无，回归覆盖实体切分。
- **loader jpeg_stop 不触发 init、删 g_handle 死字段**：改了什么——stop 只在已 init 时转发，未启动调 stop 不再解压/dlopen/disarm 换盘。为什么——清理调用把真包换 placeholder。明账——启动器从不调 stop，外部调用者受益。未验——真机 loader。
- **死字段清理**：browserMgr.logTail 只写不读删字段（局部变量照常）。行为零变化。
- **审计未报/假问题**：生产函数无整函数死代码；downloadBrowser 顶层 "." 换整 cache 不可能（found 是文件 rel 不为 "."，同族顶层文件/保留名记账）；资产缓存当前不撞 key；masquerade、守护关假活、墓碑、404 pad、控制台 404 登录特设不改。记账未修：deb closure 第一备选/Pre-Depends/Provides 第二 provider、installPkgs 首错继续下载、downloadBrowser 顶层文件与保留名、browserMgr.starting 只写不读与 stop/wipe 竞态、country 旧代际堵新代际、浏览器 script ID/shot 旧帧、fetchDeb 大包截断重试、login 桶满、JS 日志/UA 漂移、disarm 相对路径、build.sh arm64 ISA 地板、CI 缓存毒化/head gate/launcher-sync timeout、plain404 重复渲染、egress persist churn、wsPing deadline 竞态等低项，下一轮继续。
- **未验总账**：本地无 Go 工具链，靠 CI 带 tag vet/test 双绿；真机五节点、128MB/arm64、首装 probation、浏览器、loader 待真机。正常版启动器逻辑改了（probation），覆盖 app.py/app.js 拿修复；退休版仅版本行。

## 2026121985（2026-12-24）

全仓审计第二轮（main/home、features、launcher/tools/loader/workflows 三席逐段读+引用计数）：真问题修、假的不改、特设不动、退休版逻辑不碰（仅版本行同步，CI 版本门要求）。逐项：改了什么 / 为什么 / 明账 / 未验。

- **隧道探活 jitter 恢复**：改了什么——probeJitter 按比例缩放 rand16 到 0–7 分钟。为什么——此前 uint16 直接转 time.Duration 是纳秒，jitter 最大 65µs，探活恒为 4 分钟节拍器，与注释「避免 metronome」相反。明账——探活间隔恢复随机散布。未验——真机探活时序。
- **混合换行 head 终止符取最早**：headOnly/joinHeadRest/headerHeadComplete 共用 headEnd。为什么——LF 结尾的 head 后 body 里出现 CRLFCRLF 时，旧逻辑把 body 当 head 扫描/截断。明账——常规 CRLF 客户端零变化。未验——无，回归覆盖。
- **freePort 回退有界**：argo 端口冲突时重试上限 16 次，仍撞面板端口则选相邻端口让 bind 暴露真错误。为什么——旧逻辑 freePort 恒回 18080 且面板正好 18080 时在 gMu 内忙等死循环。未验——无。
- **fixedRetryWaitLocked 用传入 now**：此前参数是死的、内部重取真实时间，假时钟测不到。行为不变。
- **notes 外部损坏自愈**：publish 内容未变时读回文件 decode 比对，不再只 stat 存在。为什么——notes 被外部截断/改坏但仍存在时旧逻辑永久跳过重写。明账——publish 非热路径，多一次读文件。未验——无。
- **死判断清理（main/home）**：supervise 不可达 5 分钟钳制、loadState 同目录扫两遍、damaged 死分支、publishableHost 重复 ToLower、chat_id 重复 TrimSpace、statusPayload 容量硬编码 32 改房间表求和。行为零变化（loadState 候选集改为单次扫描快照，更一致）。
- **Xvfb 部分安装自愈**：每次 ensure 检查 Xvfb 本体 patch 标记，缺失就地补打。为什么——装到一半崩溃留下未打补丁本体，三文件完整性门放行、永不重装，有头每次死在键盘激活。未验——真机有头。
- **smokeBrowser 输出封顶**：CombinedOutput 改 32KB tailBuffer。为什么——刷屏二进制 15 秒内可吃数百 MB，错误信息还整段进状态行。明账——缺库行在尾部保留，诊断不受影响。未验——真机浏览器。
- **deb 硬链接与绝对 symlink 不再静默丢**：extractDebLibs 的 TypeLink 按 basename 建链（同自环防护）；extractDebTree 的 TypeLink 链到树内目标、绝对 symlink 改写为树内相对路径。为什么——soname 是硬链接/绝对链接时旧逻辑静默缺文件，smoke 循环重装同包仍缺。未验——真机浏览器/Xvfb 安装。
- **TCP_SND_CAP_KIB 显式设置全档生效**：env 检查移到生存门之前并加 1GiB 上限防溢出。为什么——129MB+ 时该旋钮是死的，与「owner-set 逃生口显式设置仍绑定」自述口径冲突；未设时 129MB+ 仍不限、128 档原样。未验——无，回归覆盖。
- **monitor 高频轮询基线**：仅间隔 >200ms 或首次才刷新速率基线。为什么——多标签连刷时基线每 call 推进，CPU/网速冻结旧值。未验——无。
- **cleanup 不误删用户 .tmp 文件**：ownTempName 的 .tmp- 分支限定 12 位 hex（编辑器临时名形态）。为什么——用户上传 .tmp-abc 一小时后被 housekeeping 删。未验——无，回归覆盖。
- **applySettings 守护开关转换不再被隧道变更跳过**：guard 转换抽成闭包，tunnelChanged 分支 return 前先跑。为什么——同一次保存同改隧道+守护开关时旧 probe 计数不重置、关守护后已注册隧道不立即公布。明账——守护关语义本身是特设，未动。未验——真机同改保存。
- **launcher STATE_DIR trim**：Python/Node 两版先 strip 再用并写回 env。为什么——STATE_DIR 带空白时 launcher 建字面空格目录、codec 却 trim 后读另一目录，settings/floor/state 分叉。明账——正常版 app.py/app.js 逻辑改动，要拿到需覆盖启动文件；不覆盖重启照样拉 1985 本体。未验——真机带空白 STATE_DIR。
- **launcher seen-state 类型清洗**：trial/bad 只认 64 位 hex、tdeath 只认 0..2 整数、tstart 只认 1，两版一致。为什么——损坏状态 tdeath="x" 崩 Python 启动器、非字符串 trial 写出黑名单不认的 bad。未验——无，语法已验。
- **launcher 死代码**：删 app.py 恒等 cfg 过滤；parse_version("0") 与 parse_version(0) 统一返回 None。
- **publish_shelf 防线**：manifest 版本限 1..12 位（超长数字串此前 int() 抛错不在 try 内）；发布前校验 manifest entries 的 sha256/size 与本地 .so 一致，手动跑不再能把自洽性坏掉的货架推绿。
- **CI 版本门 fail-closed**：两 workflow 的 version.txt 先验 1–12 位纯数字再拼 grep 正则/做数值比较，launcher-sync 的远程 manifest 版本同样验。为什么——version.txt 写成 .* 时版本同步检查恒过、单调门比较报错走 false 照样 publish。
- **SIGILL gate 加固**：临时文件改 mktemp+trap 清理（可预测路径 symlink 截断风险）；EVEX 首字节 0x62（AVX-512）与 VEX 一并判 fail，补第二道防线盲区。
- **审计未报/假问题**：生产函数全有引用、无整函数死代码；masquerade 头、守护关假活、墓碑、404 pad、控制台 404 登录核过为特设/实测成立，不改。记账未修：首装无旧备份坏包 probation 漏洞（大账，涉及 update-guard 语义另批）、JS 版日志前缀/UA 与 Python 漂移、loader jpeg_stop 未启动触发 init 与 disarm 相对路径、build.sh arm64 C 侧 ISA 地板、cronJobs 损坏 JSON 静默清零、deb closure 只取第一备选、filteredLibDir 建链失败空目录、downloadBrowser 顶层 "." 换整 cache、installPkgs 出错后继续下载、资产缓存 key 身份、serveJoin 宽容 JSON、plain 404 重复渲染、diag 整表截断。
- **未验总账**：本地无 Go 工具链，靠 CI 带 tag vet/test 双绿；真机五节点、128MB/arm64、探活时序、有头浏览器、STATE_DIR 空白待真机。正常版启动器逻辑改了（STATE_DIR trim、seen 清洗），覆盖 app.py/app.js 拿修复；退休版仅版本行，逻辑未碰。

## 2026121984（2026-12-24）

全仓审计批（main/home/features/launcher/tools/loader/测试三席逐段读+引用计数）：真问题修、假的不改、特设不动。逐项：改了什么 / 为什么 / 明账 / 未验。

- **手填内存上限跨 128MB 门触发核心重建**：改了什么——settingsCoreChanged 纳入 MemLimitMB。为什么——HY2 窗口/流数上限/BBR profile 建核心时按 memLimit 写死，此前改内存只刷新软上限/GC，128→256 后 HY2 仍 2/5MiB+65 流顶、256→128 后仍 16MiB 无流顶，生存保护没跟上且与控制台「保存后立即生效」矛盾。明账——改内存上限现在会重建核心（短暂重连），这是正确性代价。未验——真机跨门改档未测。
- **WS idle 回收对 mux 会话生效**：改了什么——pingLoop 在 NewConnection 之前 spawn（此前在其返回后）。为什么——mux 会话 demux loop 就在 NewConnection 内部跑，存活期间 ping 永不启动，1983 的 180s 回收对它无效、切网残留占槽。明账——ping 在握手期也跑，60s 首帧、lastRead 建连即置，握手 30s 截止不变。未验——真机切网计时。
- **游戏 join 空 id/满额未登记 id**：改了什么——issueGameID 满 4096 返回空、serveJoin 空 id 回 429。为什么——此前限流/满额时空 id 或未登记 id 建共享 session 占座、无 cookie 可刷新。明账——满额访客吃 429 与 lobby busy 同口径。未验——无。
- **upload 长截止收窄**：改了什么——10 分钟读截止只给路径以 /api/file 结尾的控制台上传（此前含 /api/ 的公开 score/join 带 op=upload 也能借，慢滴占 httpSem 槽放大 20 倍）。明账——控制台上传路径不变。未验——无。
- **chat_id 清除 trim**：改了什么——chat_id 先 TrimSpace 再判 "-"（此前 " - " 被当字面值存入、整笔保存被校验拒绝）。未验——无。
- **截图空帧真错误、click/key 错误不被第二段覆盖**：captureScreenshot 两路都空帧时合成错误（此前返回 nil,nil，报错变 <nil>）；mousePressed/keyDown 失败不再被 Released/keyUp 成功清掉。未验——真机浏览器。
- **版本解析 Unicode 数字**：正常版 Python 启动器与 tools 两处 isdigit 加 isascii（"²" 此前 isdigit 真、int 抛错，manifest 带该值可崩启动器）；make_manifest 裸文件名 out 不再 makedirs("") 崩。未验——无，语法已验。
- **退休载荷问题只记账未改**：审计发现 Node 退休版 score 非对象 JSON 可 TypeError 崩进程、__proto__ 类房间被误认，Python 退休版 room 非字符串、score 无穷大可抛未捕获异常掐连接。退休版是 king 的变体、只同步版本行，本批未改其逻辑，等 king 批准再修；与正常版的逻辑漂移（tdeath 两次宽恕、手动包放行、不安全地址保盘等）同属大账另议。
- **死代码/无用判断删**：hy2Inbound.logger 只写不读字段、perIPCeil >=1024 两条死分支（唯一调用方生存档）、hy2WindowMB 未用 mode 参数、memNoteWithHigh 中间组残留参数与文案（预算已删、生产恒 false）。行为零变化，测试调用同步改。未验——靠 CI 带 tag vet/test。
- **审计未报/假问题**：生产函数全有引用、无整函数死代码；墓碑字段、masquerade 头、UpgradeHTTP buffered reader、守护关语义核过为特设/上游同形，不改。Xvfb 部分安装不自愈、smokeBrowser 输出无上限、deb 硬链接静默丢、monitor 高频轮询基线、notes 外部损坏不自愈等低项记账未修（浏览器面/低影响，下一批评估）。
- **未验总账**：本地无 Go 工具链（依赖 go>=1.27.4），靠 CI 带 tag vet/test 双绿；真机五节点、128MB/arm64、跨门改档、切网计时待真机。正常版 app.py 逻辑改了一处（版本解析 isascii），要拿到该修复需覆盖 app.py；不覆盖重启照样拉 1984 本体运行。app.js 与退休版仅版本行，重启拉新版即可。

## 2026121983（2026-12-24）

1982 全面复查后的修复批。逐项：改了什么 / 为什么 / 明账 / 未验。

- **WS 空闲回收（切网残留）**：改了什么——隧道 WS 会话（VMess/VLESS/Trojan 三节点共用 serveWS）新增 ping 循环：每 60s 发一帧 WS ping，任何入站字节（pong 或数据）刷新活跃时间，180s 无入站则关会话、释放连接治理槽；写路径加锁串行化，ping 帧与数据帧各自整帧写出、不交错。为什么——隧道腿是 cloudflared 回环连接，TCP keepalive 探的是回环不是客户端，客户端切网后旧会话靠 cloudflared 察觉才释放，128MB 档吃配额、大档计数虚高。明账——闲置长连靠 pong 保活，不会被误杀；不回 pong 的客户端（极少数非标准实现）180s 被关；ping 帧是标准 WS 控制帧，观察面不新增。未验——真机切网残留计时未测，待真机验槽位约 180s 内释放。
- **前门 keepalive 钉值**：改了什么——前门 accept 后显式 SetKeepAliveConfig（Idle 15s、Interval 15s、Count 9）。为什么——Go 默认已开 keepalive，但数值随工具链版本漂移，钉死后闲置半开连接（切网旧 TCP）约 150s 自回收的口径可复现。明账——有未确认数据在飞的连接 keepalive 不触发、仍靠重传超时（分钟级），这条钉值解决不了，已知。未验——真机切网回收时长未计时。
- **favicon 固定长度**：改了什么——ICO 载荷从 PNG 改未压缩 BMP（16×16 BGRA + AND 掩码），总长固定 1150 字节，所有部署等长；图案、配色池、每像素盐噪声保留，文件字节仍每部署不同。为什么——PNG 长度随盐在约 480–500B 窄带漂移，长度分布本身是族指纹，且与首页/404 长度同源于盐可交叉关联。明账——文件从约 490B 涨到 1150B，带宽可忽略；同部署原本就稳定，这次修的是跨部署长度面。未验——无，新增回归钉死 1150 字节。
- **per-IP surprise 修**：改了什么——自动单 IP 连接顶只在 128MB 生存档绑定；129MB 以上只填 max_conn 时不再自动套单 IP 顶（256/512/1024），MAX_CONN_PER_IP 环境变量仍是显式单 IP 旋钮、任何档位生效。为什么——1982 口径是 128 以上不防，用户只填总数却被没填过的单 IP 顶拒绝，属 surprise 限制。明账——129MB 以上单 IP 可占满手填总数，这是按口径的取舍；128MB 档单 IP 顶原样。未验——无，治理器逻辑有现存回归覆盖。
- **删 wrapper 与陈旧注释**：改了什么——删 memBudgetWithHigh 直通 wrapper（memory.high 减半预算 1982 已删、只剩直通），调用方与测试改直调 memBudgetForMode；清理陈旧注释：memBudget 头注释的 <=160/129–160 旧口径、meminfo 1024 封顶旧述、tcpBufferFloor 的 memTierTable/<=160 旧述、hy2Window 的 eco 保留旧述、聚合注释的 2049 流顶旧述、perIPCeil 的 eco 绑定旧述，全部对齐 1982 现行形态。为什么——注释与代码矛盾会误导下一轮审计与施工（本轮复查即因此多花核对）。明账——纯删除与注释，行为零变化。未验——无。
- **特设未动**：404 pad 形状（空格填充长度归一化）为特设面，本批不改；soft 余量（129MB 以上 cap/16 钳 [8,32]MB）维持 1982 口径，未再放宽。
- **未验总账**：本地无 Go 工具链，靠 CI 带 tag vet/test 全绿；真机五节点、128MB/arm64、切网残留计时、WS ping 长连保活均待真机。启动器逻辑未改（仅版本号），重启拉新版即可，不用覆盖启动文件。

每版发版时在本文件顶部追加一条（与版本提交同批）。条目只写用户能感知或生存相关的变化，细节看提交记录。

## 2026121982（2026-12-24）

- 限制删除二期（真机断流改善后继续松绑）：生存门从 160MB 收回正好 128MB，129–160MB（含 150MB）面板全部放开与大档同待遇；129MB 以上自动限制全删——连接总数、单 IP、HTTP 并发池、HY2 单连接流数顶（字段不再下发、上游无界）、聚合流/会话顶、TCP 发送 cap 全不限，UDP 缓冲平 64MiB、TCP 自动调优天花板地板平 32MiB（档位表删除），accept 队列 16→256。只留真保命线：软上限（GC 靠它配速）、fd 上限、防慢速攻击超时；手填最大连接数与 env 逃生口保留。
- 性能档位模式塌缩：129MB 以上省电/均衡/全速与自动完全等同（软上限、GC、连接、窗口、BBR profile 不再分叉），控制台选项保留仅为兼容；128MB 生存档模式差异与全部限制原样不变。选了省电期望省内存的大档用户请注意：不再省。
- 内存探测放开：无 cgroup 时 MemTotal 不再封顶 1G 预算、按系统总量算（共享宿主误判大内存时可在控制台手填上限）；memory.high 中间组减半预算删除，只保留节流警告文案。
- 明账：129–160MB 放开后 HY2 窗口 16/20MiB，单条 flood 连接约 +41–48MB、多条叠加可能 OOM——这是按「128 以上不防」口径的取舍，128MB 档不受影响。
- 启动器逻辑未改（仅版本号），重启拉新版即可，不用覆盖启动文件。

## 2026121981（2026-12-24）

- 低备注四件收尾（1980 评审备注）：游戏分数接口只认小写 name/score 两键，大写变体与多余键拒绝（此前 JSON 大小写不敏感会接受第二种拼写）；浏览器包解压错误文案不再回显压缩包内路径；陈旧注释对齐现行形态；测试 must 失败带调用点文件行号。
- 测试样板余量收尾：JSON 解码样板收敛为 mustJSON，新增三处回归（分数键大小写、解压文案、must 调用点）。
- 启动器逻辑未改（仅版本号），重启拉新版即可，不用覆盖启动文件。

## 2026121980（2026-12-24）

- 代码精简（功能/性能/隐蔽三门实测不减弱）：启动器改为单正本加 CI 生成，删 7 件逐字复制件（旧 raw 直链 launcher/index.js、launcher/python/normal/app.py、launcher/node/normal/{app.js,index.js,package.json}、launcher/node/retire/{index.js,package.json} 失效，改拿正本：Python 用 launcher/app.py、Node 用 launcher/app.js 改名 index.js 并配 launcher/package.json，退休版拿 python/retire/app.py 或 node/retire/app.js 改名配平铺 package.json）；核心死代码与重复合并、测试样板收敛，净减约 5800 行。本地压测吞吐不劣于 1979、内存峰同档，garble 出货形态协议词计数不变、strings 不增。
- 启动器逻辑未改（仅版本号），重启拉新版即可，不用覆盖启动文件；手动换启动器时按新正本路径取。

## 2026121979（2026-12-24）

- 限制删除、性能放开：161MB 以上自动/均衡/全速的连接总数、单 IP、HTTP 子池与 HY2 聚合流/会话顶全部删除不限（NAT 多连接不再被拒），只留 HY2 单连接 2049 流顶、QUIC 窗口、fd 与软上限 GC；GC 静态表删除、只留软上限单闸（161MB+ 自动/全速不再钉 GC 百分比，RSS 骑软上限），软上限余量收至 16–32MB。省电档自选限制、控制台手填最大连接数与 env 逃生口保留，128MB 生存档限制不变。
- 128MB 生存档 HY2 聚合流顶 128→96 条（单源同 96，UDP 会话仍 128、软上限 120MB 不变）：flood 峰值在硬上限下留余量，超顶拒新流不断连、多设备同连超顶重试即可。HY2_AGG_STREAMS 逃生口同步移动单源顶（填 0 全不限、填数三顶同数），此前单源顶残留不随 env 走。
- HY2 带宽文案更正（1978 条目单侧说法有误，历史不回改）：双侧没填/双填 0 = BBR；只填一侧是不对称形态——填了的一侧定速、没填的一侧 BBR，要定速请双侧都填真实带宽 80% 左右。控制台占位与说明已按此更正。
- UDP 缓冲不丢档：控制台保存重建、改内存档后 HY2 socket 缓冲按新档重设（此前重建/改档会丢档回默认）；setsockopt 先探针+读回验证，被系统钳制时不裸设、控制台 diag 点名。
- 修三处真错（审计 1978）：128MB 档 TCP 发送缓冲 cap 探针时序——此前可能在系统上限抬升前误判不可用并粘死整进程，现先抬地板再探、每次刷新重探、重建后重探；出站包装遮蔽上游可选接口——生命周期启动、自拨回环守卫、并行拨号、UDP 目的语义此前全档位退化，现全部显式转发且并行路径同样吃发送 cap；聚合 env 单源残留（见上）。
- 启动器逻辑未改，重启拉新版即可，不用覆盖启动文件。

## 2026121978（2026-12-24）

- HY2 默认改 BBR：带宽双侧没填（或双填 0、清除）不再补默认 50/100，双向走 BBR 自适应、客户端声明带宽被忽略，订阅/链接也不再发带宽参数。手动填数仍是定速（Brutal）逃生口，填真实带宽 80% 左右、双侧都填；只填一侧不会让另一侧单独变 BBR，声明带宽的客户端仍双向定速。NekoBox 节点链接导入此前本就丢带宽跑双 BBR，行为基本不变；Clash 订阅导入从默认定速 50/100 改为 BBR。省电档 BBR 不再降 conservative、与自动/均衡同 standard，全速保持 aggressive。
- HY2 聚合封口（阶段一）：新增聚合流预算，全部连接合计 128MB 档 128 条流、UDP 会话 128，超额拒新流不断连，大档调松（256MB→512、512MB→1024、1G→2048、2G→4096、3222+→8192）。此前每连接流顶只 bound 单连接，多连接 flood 聚合无界。连接数本身仍无硬顶（上游无此旋钮），靠聚合预算封口。控制台「最大连接数」文案对齐：只计直连（REALITY）与隧道长连接，HY2 不计入此数。
- 128MB 档 TCP 发送缓冲 cap 256KiB（前门与出站两腿）：停滞连接自动调优每条可钉约 2.5MB 内核发送队列，32 条约 80MB；cap 后约 0.47MB/条，单流实测约 41Mbps@RTT100ms。设前探针验证系统上限，探不过自动不设、保持自动调优，绝不裸设被钳。256MB+ 不设 cap。
- TCP 自动调优天花板按档抬地板（tcp_rmem/tcp_wmem 上限）：256MB 档 4MiB、512MB 档 8MiB、1G+ 16MiB、3222MB+ 32MiB，160MB 以下生存档不抬。只抬上限、写后读回验证，/proc 写不动的面板自动保持原样。
- GC 静态表两档修正（同负载 A/B 实测）：512MB 档自动 GC 200→120 守峰（稳态 RSS 此前达软上限 91%），2G 档自动 GC 400→600 吃满（此前仅约 49%）；其余档与全速/均衡/省电不变，128MB 生存档不动。混合 GC 控制器拆到 1979。
- 内存档位旋钮收敛成单一档位表（纯重构，逐档逐模式等价验证）；修软上限两处不一致：2G 面板自动软上限 1984→2015MB 不再低于 2047MB 面板，均衡档大内存软上限不再高于自动档（3222MB 均衡 3174→3122MB）。128MB 软上限保留 120MB 定版（真机空载 80 多、用力 90 多、最多约 100MB，压榨峰贴 120MB 为目标，不降软上限；峰值真机层未验）。
- 启动器逻辑未改，重启拉新版即可，不用覆盖启动文件。

## 2026121977（2026-12-24）

- 各档吃满旋钮（生存形态只留 128MB 档，256MB+ 放开）：GC 自动按档 128:100/256:300/512:200/1G:250/2G:400/3222+:600；UDP 缓冲按档真 setsockopt 到 HY2 socket（此前只抬 sysctl 地板，socket 实际是核心固定 8MB），2G→32MiB、3222+→64MiB、128MB→4MiB；软上限余量 2G+ 放宽到 64–128MB，256MB 档软上限 224→240MB 脱离生存闸（实测软上限+GC 是 256 档吞吐闸）。
- HY2 QUIC 窗口 A/B 定版：256MB+ 流窗口 8→16MiB（RTT~100ms 单流实测 +28%），连接窗口保持上游 20MiB（翻倍只 +2~4% 且 flood 内存翻倍）；128MB 生存档反向收紧到流 2MiB/连接 5MiB + 每连接流顶 129→65，聚合预算压单连接 flood 内存（默认带宽档无感知，超顶排队不断连），软上限 110→120MB。
- memory.high 中间组：节流线远低于上限时预算按上限一半收、GC 封顶 150（实测按上限组吞吐持平、RSS 峰更低；按节流线组 GC 烧 38% 吞吐 -66%，否决），手动填的内存上限不收。
- HY2 带宽默认 50/100 不动：Brutal/BBR 三臂实测同好，断流未终判，小队列/高 RTT/低速边界待补测。
- CI：garble/zig 缓存、下载超时重试与滴流断开、Tools 步 10 分钟/job 30 分钟超时，防工具下载卡死整跑。
- 启动器逻辑未改，重启拉新版即可，不用覆盖启动文件。

## 2026121976（2026-12-24）

- HY2 每连接流数设顶（按内存档：128MB→129、512MB→513、2G+→2049 封顶，eco 半，含认证流名额）：上游默认近乎无顶，一条连接可钉住无界流状态（实测闲置流约 37KB 堆、活跃流随规模 73–340KB）。超顶排队等信用不断连。
- TCP 404 补 nosniff，与原始 400 及 HY2 masquerade 的 h3 404 头面齐平（实测 h3 三头都在，疑似死头证伪）。
- memory.high 节流警告不再被预算来源提示吞掉，两条一并显示。
- HY2 QUIC 窗口退回上游 8/20MiB（1975 的 1G+ 翻倍实测 flood 内存翻倍、吞吐收益未 A/B 证明，先退，证明再翻）。
- CI vet/test 改带出货 tags（with_utls with_quic）真构造校验，REALITY e2e 在 CI 跳过、本地/真机跑。
- 启动器逻辑未改，重启拉新版即可，不用覆盖启动文件。

## 2026121975（2026-12-24）

- 大内存档真缩放：GC 目标随档放大（2G+ 自动 GC150→400、全速→600，3222MB 面板堆目标不再钉在 ~90MB，RSS 会涨进真有内存）；单 IP 连接上限随档放大（2G+ 256→1024）；HY2 QUIC 接收窗口 1G+ 档翻倍（16/40MiB，帮上传高 RTT）。
- 内存显示说清口径：仪表卡标「主进程 RSS / 上限」，软上限/GC/系统节流线 memory.high 一并显示（节流线远低于上限时警告：RSS 钉住是面板节流，不是本进程预算）；RSS 不含浏览器等子进程。
- HY2 带宽提示说清：Clash 订阅导入才走定速（多线程合计封顶），NekoBox 链接导入丢带宽走 BBR，单侧填 0 连带另一侧变 BBR。
- 启动器逻辑未改，重启拉新版即可，不用覆盖启动文件。

## 2026121974（2026-12-23）

- 审计 1970–1973 修真 bug：浏览器临时文件清理只认确切生成形态，不再误删同名前缀用户文件/目录；配置冲突提示只在 env 真生效时报，不再误导删除；凭据字段含内部空白即拒；publish 在途停机后不再落盘/发 TG。
- 启动器逻辑未改，重启拉新版即可，不用覆盖启动文件。

## 2026121973（2026-12-23）

- lifecycle coordinator：停机/重启/保存的时序门收紧，stop 等待与防复活。
- 手动刷新隧道只对临时隧道；固定隧道点击拒绝并说明靠官方自动重连保域名。

## 2026121972（2026-12-23）

- 身份自愈：REALITY 公钥可由私钥重导，不整对轮换；HY2 证书门（P-256、SAN 覆盖 SNI、到期前 30 天轮换，改 SNI 后下次重启换 pin，订阅自动更新无事）。
- publish 单锁快照+指纹复检；host 小写归一；裸 trycloudflare.com 降级；凭据 canonical 落盘；配置冲突/半对诊断点名。
- 浏览器下载唯一临时名+原子换目录；启动器 rename 后 fsync 父目录。

## 2026121971（2026-12-23）

- sing-box v1.14.4 → v1.14.10 整批前滚（utls 为 alpha 版，在 REALITY 握手路径，真机五节点验收）。

## 2026121970（2026-12-23）

- fd 软上限提升；UDP buffer 按内存档抬地板；HY2 masquerade 静态 plain 404；REALITY max_time_difference 5m（面板时钟漂移超 5 分钟 REALITY 会断）。

## 2026121969（2026-12-23）

- 全量审计批：WS 多 Connection 头裸 400 脸+槽位泄漏、inbound panic 槽泄漏、畸形头 stock 400 脸、全数字非法 IP 公布堵 egress、固定隧道降级重试被无限推迟、deb 索引解析慢、文件名单引号注入、probation 两次强制重启拉黑好包等修复。
- 启动器逻辑改了，需覆盖 app.py / index.js。

## 2026121968（2026-12-23）

- 修 1967 质检批：隧道守护竞态、固定隧道降级形态、core-health 表面、cron/deb/launcher-sync。

## 2026121967（2026-12-23）

- 隧道守护开关，默认关 = eooce 撒手式：注册成功即公布，不探活撤下、不主动重启 connector，靠官方 cloudflared 重连保域名不变。打开才严格：探活 2 连败撤下、约 9 分钟窗重启。关时假活是明示取舍，控制台有警告。

## 2026121966（2026-12-23）

- probation 离线回退；HY2 obfs 墓碑重建；构建启动器单调门；探活重启窗。

## 2026121965（2026-12-23）

- 吸收外部升级：启动器原子写、CDP/ZIP/deb 加固、live HTTP 预算。

## 2026121964（2026-12-23）

- watchdog 公布防抖（两连败撤、一好恢复）；launcher-sync 单调门；recover 运维换包保护。
- 1963 同日被本版取代。

## 2026121963（2026-12-23）

- 质检批：probation/disarm/floor 生存线（崩溃包回滚收敛、floor 延后 probation 满 60s 才抬）、deb 索引流式解析、HY2 混淆空=保留/`-`=清除、浏览器 CDP 写期限/运行中 install 拒绝/symlink 逃逸拒绝/wipe 带 .bak、强制重启先停浏览器、cron 排队复查、savePrefs 编码后限额。
- P0 修复在启动器，需覆盖 app.py / index.js。

## 2026121962（2026-12-22）

- 浏览器二进制推流提帧：一条长连接长度前缀推 JPEG、丢旧帧、q60、解除帧率上限、帧率显示、断流回退轮询。60fps 受带宽 bound，不保证。

## 2026121961（2026-12-22）

- 吸收 eooce 更新包真缺口：停机回收浏览器/Xvfb 不留孤儿；配置拼错/布尔垃圾值在控制台 diag 点名（不进面板日志）；控制台 bfcache 返回旧表重拉状态。

## 2026121960（2026-12-22）

- 控制台按钮按压感加强：厚底边、按下下沉+缩小+深内凹、触摸即时按压类+轻震。

## 2026121959（2026-12-22）

- 吸收外部参考：更新地址强制 https、更新后 60 秒试用期崩溃自动回滚（主动重启不清算）、真实 IP 取 XFF 最后一段、cron 排队+严格校验、清理只删自家临时文件、文件编辑上限放宽、游戏打完才能交分且如实显示。
- 启动器逻辑改了，覆盖 app.py / index.js 吃满；不覆盖也能跑新版。

## 2026121958（2026-12-22）

- 吸收外部核心审查：单 IP 连接上限 64→256（全速 512，128MB 默认仍 64）、Mux/XUDP 认证后解除 30 秒读期限（持续 UDP 超 40 秒不断）、隧道新注册不干等公布/持续验证不过约 6 分钟重启/固定隧道降级退避重试、early-data 热重建失败回滚。
- 默认 BBR 不改：50/100 占位默认同方向约定保留，双 0 走 BBR。
